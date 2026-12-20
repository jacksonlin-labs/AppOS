//! Pure SELinux class numbering, status-page and libselinux text protocols.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{fence, AtomicU32, Ordering};

/// A filesystem's `genfscon` rules (M3-04), as the kernel's `security_genfs_sid` uses
/// them: the longest path that is a plain string prefix of the inode's path from the
/// mount's root wins. Only the inline context form, `(genfscon FS "PATH" (USER ROLE TYPE
/// ((LOW) (HIGH))))`, which is what the image's plat_sepolicy.cil writes; its label is
/// `USER:ROLE:TYPE:LOW`, as an inode shows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Genfs {
    rules: Vec<(String, String)>,
}

impl Genfs {
    pub fn from_cil(text: &str, fstype: &str) -> Genfs {
        let mut rules = Vec::new();
        let head = format!("(genfscon {fstype} \"");
        let mut rest = text;
        while let Some(at) = rest.find(&head) {
            rest = &rest[at + head.len()..];
            let Some(end) = rest.find('"') else { break };
            let path = &rest[..end];
            let tail = rest[end + 1..].trim_start();
            if let Some(label) = inline_context(tail) {
                if !rules.iter().any(|(p, _): &(String, String)| p == path) {
                    rules.push((path.to_string(), label));
                }
            }
        }
        // Longest first, as the kernel keeps them.
        rules.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        Genfs { rules }
    }

    /// `path` from the mount's root, "/" for the root itself.
    pub fn label(&self, path: &str) -> Option<&str> {
        self.rules.iter().find(|(p, _)| path.starts_with(p.as_str())).map(|(_, l)| l.as_str())
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

/// `(USER ROLE TYPE ((LOW) (HIGH))))...`: the label, from the low level.
fn inline_context(text: &str) -> Option<String> {
    let body = text.strip_prefix('(')?;
    let mut words = body.split_whitespace();
    let (user, role, kind) = (words.next()?, words.next()?, words.next()?);
    let level = body.split("((").nth(1)?;
    let low = level.split(')').next()?.trim();
    let ok = |w: &str| !w.is_empty() && w.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.');
    if !ok(user) || !ok(role) || !ok(kind) || low.is_empty() || low.contains(['(', '"']) {
        return None;
    }
    Some(format!("{user}:{role}:{kind}:{}", low.split_whitespace().collect::<Vec<_>>().join(" ")))
}

/// A policy class and its one-based permission numbers, as exposed by selinuxfs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Class {
    pub name: String,
    pub index: u16,
    pub perms: Vec<(String, u32)>,
}

/// Classes in the policy's classorder, followed by unordered declarations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClassTable {
    classes: Vec<Class>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token<'a> {
    Open,
    Close,
    Atom(&'a str),
    Quoted,
}

/// Linear CIL lexer; comments and quoted strings cannot affect nesting.
struct Tokens<'a> {
    text: &'a str,
    pos: usize,
}

impl<'a> Iterator for Tokens<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let bytes = self.text.as_bytes();
        while self.pos < bytes.len() {
            let start = self.pos;
            self.pos += 1;
            match bytes[start] {
                b';' => {
                    while self.pos < bytes.len() && bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                }
                b'(' => return Some(Token::Open),
                b')' => return Some(Token::Close),
                b'"' => {
                    while self.pos < bytes.len() {
                        let ch = bytes[self.pos];
                        self.pos += 1;
                        if ch == b'\\' && self.pos < bytes.len() {
                            self.pos += 1;
                        } else if ch == b'"' {
                            break;
                        }
                    }
                    return Some(Token::Quoted);
                }
                ch if ch.is_ascii_whitespace() => {}
                _ => {
                    while self.pos < bytes.len()
                        && !bytes[self.pos].is_ascii_whitespace()
                        && !matches!(bytes[self.pos], b'(' | b')' | b';' | b'"')
                    {
                        self.pos += 1;
                    }
                    return Some(Token::Atom(&self.text[start..self.pos]));
                }
            }
        }
        None
    }
}

fn atom_list<'a>(tokens: &[Token<'a>]) -> Option<Vec<&'a str>> {
    match tokens {
        [Token::Open, inner @ .., Token::Close] => inner
            .iter()
            .map(|token| match token {
                Token::Atom(name) => Some(*name),
                _ => None,
            })
            .collect(),
        _ => None,
    }
}

impl ClassTable {
    /// Read top-level CIL declarations; first declarations win across texts.
    pub fn from_cil(texts: &[&str]) -> ClassTable {
        let mut commons = HashMap::new();
        let mut declarations = HashMap::new();
        let mut declared_order = Vec::new();
        let mut inheritance = HashMap::new();
        let mut order = Vec::new();
        let mut seen_order = HashSet::new();
        for text in texts {
            let mut depth = 0usize;
            let mut statement = Vec::new();
            let mut capture = false;
            let mut head_seen = false;
            for token in (Tokens { text, pos: 0 }) {
                match token {
                    Token::Open => {
                        if depth == 0 {
                            statement.clear();
                            capture = false;
                            head_seen = false;
                        }
                        depth += 1;
                    }
                    Token::Atom(head) if depth == 1 && !head_seen => {
                        head_seen = true;
                        capture = matches!(head, "common" | "class" | "classcommon" | "classorder");
                    }
                    _ => {}
                }
                if depth == 1 && token == Token::Quoted {
                    head_seen = true;
                }
                if capture {
                    statement.push(token);
                }
                if token != Token::Close || depth == 0 {
                    continue;
                }
                depth -= 1;
                if depth != 0 || !capture {
                    continue;
                }
                // The outer opening parenthesis is intentionally not captured.
                match statement.as_slice() {
                    [Token::Atom(kind @ ("class" | "common")), Token::Atom(name), rest @ .., Token::Close] => {
                        if let Some(perms) = atom_list(rest) {
                            if *kind == "common" {
                                commons.entry(*name).or_insert(perms);
                            } else if !declarations.contains_key(name) {
                                declarations.insert(*name, perms);
                                declared_order.push(*name);
                            }
                        }
                    }
                    [Token::Atom("classcommon"), Token::Atom(class), Token::Atom(common), Token::Close] =>
                    {
                        inheritance.entry(*class).or_insert(*common);
                    }
                    [Token::Atom("classorder"), rest @ .., Token::Close] => {
                        if let Some(names) = atom_list(rest) {
                            for name in names {
                                if name != "unordered" && seen_order.insert(name) {
                                    order.push(name);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        for name in declared_order {
            if seen_order.insert(name) {
                order.push(name);
            }
        }
        let classes = order
            .into_iter()
            .filter_map(|name| {
                let own = declarations.get(name)?;
                let common = inheritance
                    .get(name)
                    .and_then(|name| commons.get(name))
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                if common.len() + own.len() > 32 {
                    return None;
                }
                let perms = common
                    .iter()
                    .chain(own.iter())
                    .zip(1u32..)
                    .map(|(name, value)| ((*name).to_owned(), value))
                    .collect();
                Some((name, perms))
            })
            .zip(1..=u16::MAX)
            .map(|((name, perms), index)| Class {
                name: name.to_owned(),
                index,
                perms,
            })
            .collect();
        ClassTable { classes }
    }

    /// Return classes in increasing selinuxfs index order.
    pub fn classes(&self) -> &[Class] {
        &self.classes
    }

    /// Look up a class by its policy name.
    pub fn by_name(&self, name: &str) -> Option<&Class> {
        self.classes.iter().find(|class| class.name == name)
    }

    /// Look up a one-based selinuxfs class index.
    pub fn by_index(&self, index: u16) -> Option<&Class> {
        self.classes.get(usize::from(index).checked_sub(1)?)
    }

    /// Whether no representable classes were declared.
    pub fn is_empty(&self) -> bool {
        self.classes.is_empty()
    }
}

/// Version of the kernel/libselinux shared status ABI.
pub const STATUS_VERSION: u32 = 1;
/// Number of u32 fields in selinux_kernel_status.
pub const STATUS_WORDS: usize = 5;

/// One coherent reading of selinux_kernel_status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusSnapshot {
    pub version: u32,
    pub sequence: u32,
    pub enforcing: u32,
    pub policyload: u32,
    pub deny_unknown: u32,
}

/// Atomic status storage. Callers serialize writers, as selinuxfs does.
pub struct StatusPage<'a> {
    words: &'a [AtomicU32],
}

impl<'a> StatusPage<'a> {
    /// Wrap existing storage without initializing it; require at least five words.
    pub fn new(words: &'a [AtomicU32]) -> StatusPage<'a> {
        assert!(words.len() >= STATUS_WORDS);
        StatusPage { words }
    }

    /// Initialize the ABI before publishing the page to readers.
    pub fn init(&self, enforcing: bool, deny_unknown: bool) {
        for (word, value) in self.words.iter().zip([
            STATUS_VERSION,
            0,
            u32::from(enforcing),
            0,
            u32::from(deny_unknown),
        ]) {
            word.store(value, Ordering::Relaxed);
        }
    }

    fn update(&self, change: impl FnOnce()) {
        self.words[1].fetch_add(1, Ordering::Relaxed);
        fence(Ordering::Release);
        change();
        fence(Ordering::Release);
        self.words[1].fetch_add(1, Ordering::Relaxed);
    }

    /// Publish an enforce write, including writes that leave the value unchanged.
    pub fn set_enforcing(&self, on: bool) {
        self.update(|| self.words[2].store(u32::from(on), Ordering::Relaxed));
    }

    /// Publish a policy load and its unknown-permission disposition.
    pub fn policy_loaded(&self, deny_unknown: bool) {
        self.update(|| {
            self.words[3].fetch_add(1, Ordering::Relaxed);
            self.words[4].store(u32::from(deny_unknown), Ordering::Relaxed);
        });
    }

    /// Retry concurrent writes using libselinux's sequence-counter protocol.
    pub fn snapshot(&self) -> StatusSnapshot {
        loop {
            let sequence = self.words[1].load(Ordering::Acquire);
            if sequence & 1 != 0 {
                std::hint::spin_loop();
                continue;
            }
            let value = StatusSnapshot {
                version: self.words[0].load(Ordering::Relaxed),
                sequence,
                enforcing: self.words[2].load(Ordering::Relaxed),
                policyload: self.words[3].load(Ordering::Relaxed),
                deny_unknown: self.words[4].load(Ordering::Relaxed),
            };
            fence(Ordering::Acquire);
            if sequence == self.words[1].load(Ordering::Relaxed) {
                return value;
            }
        }
    }

    /// Encode a coherent snapshot as the 20-byte little-endian status ABI.
    pub fn bytes(&self) -> [u8; 20] {
        let s = self.snapshot();
        let mut bytes = [0; 20];
        for (chunk, value) in bytes.chunks_exact_mut(4).zip([
            s.version,
            s.sequence,
            s.enforcing,
            s.policyload,
            s.deny_unknown,
        ]) {
            chunk.copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }
}

/// Parse the signed decimal prefix accepted by selinuxfs sscanf("%d").
pub fn parse_int(data: &[u8]) -> Result<i32, i32> {
    let mut bytes = data
        .iter()
        .copied()
        // C isspace: Rust leaves out the vertical tab.
        .skip_while(|c| c.is_ascii_whitespace() || *c == 0x0b)
        .peekable();
    let negative = match bytes.peek() {
        Some(b'-') => {
            bytes.next();
            true
        }
        Some(b'+') => {
            bytes.next();
            false
        }
        _ => false,
    };
    let mut value = 0u32;
    let mut digits = 0;
    let limit = i32::MAX as u32 + u32::from(negative);
    for byte in bytes.take_while(u8::is_ascii_digit) {
        value = value
            .checked_mul(10)
            .and_then(|n| n.checked_add(u32::from(byte - b'0')))
            .filter(|n| *n <= limit)
            .ok_or(libc::EINVAL)?;
        digits += 1;
    }
    if digits == 0 {
        return Err(libc::EINVAL);
    }
    if negative {
        Ok((-(i64::from(value))) as i32)
    } else {
        Ok(value as i32)
    }
}

/// Syntactic SELinux context; the MLS suffix retains category colons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Context<'a> {
    pub user: &'a str,
    pub role: &'a str,
    pub ty: &'a str,
    pub level: Option<&'a str>,
}

fn identifier(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.'))
}

impl<'a> Context<'a> {
    /// Validate the textual context grammar without consulting a loaded policy.
    pub fn parse(text: &'a str) -> Option<Context<'a>> {
        let mut fields = text.splitn(4, ':');
        let context = Context {
            user: fields.next()?,
            role: fields.next()?,
            ty: fields.next()?,
            level: fields.next(),
        };
        if ![context.user, context.role, context.ty]
            .into_iter()
            .all(identifier)
        {
            return None;
        }
        if let Some(level) = context.level {
            if level.is_empty()
                || !level.bytes().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b':' | b',' | b'-')
                })
            {
                return None;
            }
        }
        Some(context)
    }

    /// Return the low end of an MLS range, retaining its categories.
    pub fn low_level(&self) -> Option<&'a str> {
        self.level
            .map(|level| level.split_once('-').map_or(level, |(low, _)| low))
    }
}

/// Whether a context is syntactically acceptable to the text protocol.
pub fn context_valid(text: &str) -> bool {
    Context::parse(text).is_some()
}

/// Remove procattr's terminal NULs and at most one terminal newline.
pub fn strip_value(data: &[u8]) -> Result<&str, i32> {
    let trim_nuls = |bytes: &[u8]| bytes.iter().rposition(|c| *c != 0).map_or(0, |i| i + 1);
    let data = &data[..trim_nuls(data)];
    let data = data.strip_suffix(b"\n").unwrap_or(data);
    let data = &data[..trim_nuls(data)];
    if data.contains(&0) {
        return Err(libc::EINVAL);
    }
    std::str::from_utf8(data).map_err(|_| libc::EINVAL)
}

/// Decode a procattr write; an empty value clears the optional attribute.
pub fn procattr_value(data: &[u8]) -> Result<Option<String>, i32> {
    match strip_value(data)? {
        "" => Ok(None),
        value if context_valid(value) => Ok(Some(value.to_owned())),
        _ => Err(libc::EINVAL),
    }
}

/// Derive a process domain from an executable's conventional X_exec label.
pub fn exec_domain(scon: &str, file_label: &str) -> Option<String> {
    let source = Context::parse(scon)?;
    let file = Context::parse(file_label)?;
    let domain = file
        .ty
        .strip_suffix("_exec")
        .filter(|name| !name.is_empty())?;
    let mut answer = format!("{}:{}:{domain}", source.user, source.role);
    append_level(&mut answer, source.level);
    Some(answer)
}

/// selinuxfs context-computation transaction type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compute {
    Create,
    Relabel,
    Member,
}

fn append_level(answer: &mut String, level: Option<&str>) {
    if let Some(level) = level {
        answer.push(':');
        answer.push_str(level);
    }
}

/// Compute the service's context transition convention for a selinuxfs request.
pub fn compute_context(kind: Compute, scon: &str, tcon: &str, class: &str) -> String {
    let (Some(source), Some(target)) = (Context::parse(scon), Context::parse(tcon)) else {
        return tcon.to_owned();
    };
    if kind == Compute::Member {
        return tcon.to_owned();
    }
    if class == "process" {
        return if kind == Compute::Create {
            exec_domain(scon, tcon).unwrap_or_else(|| scon.to_owned())
        } else {
            scon.to_owned()
        };
    }
    if class.ends_with("socket") {
        return scon.to_owned();
    }
    let mut answer = format!("{}:object_r:{}", source.user, target.ty);
    append_level(&mut answer, source.low_level());
    answer
}

/// Decoded libselinux access transaction.
pub struct AccessReq {
    pub scon: String,
    pub tcon: String,
    pub tclass: u16,
    pub requested: Option<u32>,
}

fn request_words(data: &[u8]) -> Result<impl Iterator<Item = &[u8]>, i32> {
    let data = data.split(|c| *c == 0).next().ok_or(libc::EINVAL)?;
    Ok(data
        .split(u8::is_ascii_whitespace)
        .filter(|word| !word.is_empty()))
}

fn request_context<'a>(word: Option<&'a [u8]>) -> Result<&'a str, i32> {
    let text = std::str::from_utf8(word.ok_or(libc::EINVAL)?).map_err(|_| libc::EINVAL)?;
    if context_valid(text) {
        Ok(text)
    } else {
        Err(libc::EINVAL)
    }
}

fn request_class(word: Option<&[u8]>) -> Result<u16, i32> {
    let bytes = word.ok_or(libc::EINVAL)?;
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(libc::EINVAL);
    }
    bytes.iter().try_fold(0u16, |value, byte| {
        value
            .checked_mul(10)
            .and_then(|n| n.checked_add(u16::from(byte - b'0')))
            .ok_or(libc::EINVAL)
    })
}

/// Parse access contexts, decimal class and optional hexadecimal permissions.
pub fn parse_access(data: &[u8]) -> Result<AccessReq, i32> {
    let mut words = request_words(data)?;
    let scon = request_context(words.next())?.to_owned();
    let tcon = request_context(words.next())?.to_owned();
    let tclass = request_class(words.next())?;
    let requested = words
        .next()
        .map(|word| {
            let text = std::str::from_utf8(word).map_err(|_| libc::EINVAL)?;
            let digits = text
                .strip_prefix("0x")
                .or_else(|| text.strip_prefix("0X"))
                .unwrap_or(text);
            if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(libc::EINVAL);
            }
            u32::from_str_radix(digits, 16).map_err(|_| libc::EINVAL)
        })
        .transpose()?;
    Ok(AccessReq {
        scon,
        tcon,
        tclass,
        requested,
    })
}

/// Format the permissive access decision using libselinux's six-field ABI.
pub fn access_answer(seqno: u32) -> String {
    format!(
        "{:x} {:x} {:x} {:x} {} {:x}",
        0xffff_ffffu32, 0xffff_ffffu32, 0, 0, seqno, 0
    )
}

/// Decoded create/relabel/member transaction.
pub struct ComputeReq {
    pub scon: String,
    pub tcon: String,
    pub tclass: u16,
}

/// Parse compute contexts and decimal class, ignoring any object-name suffix.
pub fn parse_compute(data: &[u8]) -> Result<ComputeReq, i32> {
    let mut words = request_words(data)?;
    Ok(ComputeReq {
        scon: request_context(words.next())?.to_owned(),
        tcon: request_context(words.next())?.to_owned(),
        tclass: request_class(words.next())?,
    })
}

/// Answer a context-validation transaction with a single NUL terminator.
pub fn context_answer(data: &[u8]) -> Result<Vec<u8>, i32> {
    let value = strip_value(data)?;
    if !context_valid(value) {
        return Err(libc::EINVAL);
    }
    let mut answer = value.as_bytes().to_vec();
    answer.push(0);
    Ok(answer)
}

/// Answer a valid user transaction with an empty reachable-context list.
pub fn user_answer(data: &[u8]) -> Result<Vec<u8>, i32> {
    let mut words = request_words(data)?;
    request_context(words.next())?;
    words.next().ok_or(libc::EINVAL)?;
    Ok(b"0\0".to_vec())
}

#[cfg(test)]
mod tests {
    #[test]
    fn genfs_bpf_rules_take_the_longest_prefix() {
        let cil = r#"
(genfscon proc "/net" (u object_r proc_net ((s0) (s0))))
(genfscon bpf "/netd_readonly" (u object_r fs_bpf_netd_readonly ((s0) (s0))))
(genfscon bpf "/net_shared" (u object_r fs_bpf_net_shared ((s0) (s0))))
(genfscon bpf "/" (u object_r fs_bpf ((s0) (s0))))
(genfscon bpf "/named" some_context)
"#;
        let g = Genfs::from_cil(cil, "bpf");
        assert_eq!(g.label("/"), Some("u:object_r:fs_bpf:s0"));
        assert_eq!(g.label("/net_shared"), Some("u:object_r:fs_bpf_net_shared:s0"));
        assert_eq!(g.label("/net_shared/map_clatd_clat_egress4_map"), Some("u:object_r:fs_bpf_net_shared:s0"));
        // A plain string prefix, as the kernel compares: not path components.
        assert_eq!(g.label("/net_sharedX"), Some("u:object_r:fs_bpf_net_shared:s0"));
        assert_eq!(g.label("/netd_readonly/x"), Some("u:object_r:fs_bpf_netd_readonly:s0"));
        assert_eq!(g.label("/loader"), Some("u:object_r:fs_bpf:s0"));
        assert_eq!(g.label("/named"), Some("u:object_r:fs_bpf:s0"));
        assert!(Genfs::from_cil(cil, "tracefs").is_empty());
        assert_eq!(Genfs::from_cil(cil, "proc").label("/net/dev"), Some("u:object_r:proc_net:s0"));
        assert_eq!(Genfs::from_cil(cil, "proc").label("/stat"), None);
    }

    use super::*;

    const SOURCE: &str = "u:r:kernel:s0-s15:c0.c1023";
    const TARGET: &str = "u:object_r:init_exec:s0:c512,c768";

    fn words() -> [AtomicU32; STATUS_WORDS] {
        std::array::from_fn(|_| AtomicU32::new(0))
    }

    #[test]
    fn cil_inheritance_and_orders() {
        let table = ClassTable::from_cil(&[r#"
            ; unmatched parentheses in a comment ((())
            (classcommon file shared)
            (class file (execute))
            (common shared (read write))
            (class process (transition))
            (class service_manager ())
            (class omitted (use))
            (classorder (unordered service_manager missing file))
            (classorder (process file))
            (ignored "a string with ( and ) and \" ; still a string")
            (block nested (class hidden (read)))
        "#]);
        assert_eq!(
            table
                .classes()
                .iter()
                .map(|c| (c.name.as_str(), c.index))
                .collect::<Vec<_>>(),
            [
                ("service_manager", 1),
                ("file", 2),
                ("process", 3),
                ("omitted", 4)
            ]
        );
        assert_eq!(
            table.by_name("file").expect("file").perms,
            [
                ("read".into(), 1),
                ("write".into(), 2),
                ("execute".into(), 3)
            ]
        );
        assert!(table.by_index(1).expect("empty class").perms.is_empty());
        assert_eq!(table.by_index(3), table.by_name("process"));
        assert!(table.by_name("hidden").is_none());
    }

    #[test]
    fn cil_merge_first_declarations_win() {
        let table = ClassTable::from_cil(&[
            "(class a (own)) (common c (first)) (classorder (b a))",
            "(class a (ignored)) (common c (ignored)) (class b ()) (classcommon a c) (classorder (a b))",
        ]);
        assert_eq!(
            table.by_name("a").expect("a").perms,
            [("first".into(), 1), ("own".into(), 2)]
        );
        assert_eq!(
            table
                .classes()
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>(),
            ["b", "a"]
        );
    }

    #[test]
    fn cil_permission_limit_includes_common() {
        let perms = (1..=32)
            .map(|n| format!("p{n}"))
            .collect::<Vec<_>>()
            .join(" ");
        let text = format!(
            "(common c ({perms})) (class too_many (extra)) (classcommon too_many c)
            (class exact ()) (classcommon exact c) (class own_bad ({perms} extra))
            (class good (read)) (classorder (too_many own_bad exact good))"
        );
        let table = ClassTable::from_cil(&[&text]);
        assert_eq!(table.classes().len(), 2);
        assert_eq!(table.by_index(1).expect("exact").name, "exact");
        assert_eq!(
            table.by_index(1).expect("exact").perms.last(),
            Some(&("p32".into(), 32))
        );
        assert_eq!(table.by_name("good").expect("good").index, 2);
    }

    #[test]
    fn cil_empty_and_missing_lookups() {
        let table = ClassTable::from_cil(&["(classorder (unknown))", ""]);
        assert_eq!(table, ClassTable::default());
        assert!(table.is_empty());
        assert!(table.by_index(0).is_none());
        assert!(table.by_index(u16::MAX).is_none());
        assert!(table.by_name("missing").is_none());
    }

    #[test]
    fn cil_only_top_level_and_unquoted_atoms() {
        let table = ClassTable::from_cil(&[r#"
            (ignored class fake (read))
            (string "(class fake2 (read))")
            (class quoted ("read"))
            (class valid (read; ) comment
                write))
            (classcommon valid absent)
            (class unclosed (read)
        "#]);
        assert_eq!(table.classes().len(), 1);
        assert_eq!(
            table.by_index(1).expect("valid").perms,
            [("read".into(), 1), ("write".into(), 2)]
        );
    }

    #[test]
    fn cil_late_classcommon_and_common() {
        let table = ClassTable::from_cil(&[
            "(class file (execute)) (classcommon file c)",
            "(common c (read))",
        ]);
        assert_eq!(
            table.by_index(1).expect("file").perms,
            [("read".into(), 1), ("execute".into(), 2)]
        );
        assert!(!table.is_empty());
    }

    #[test]
    fn cil_lexer_unicode_quotes_and_comments() {
        let tokens = Tokens {
            text: "; (\n(foo \"中文(\\\")\" bar)",
            pos: 0,
        }
        .collect::<Vec<_>>();
        assert_eq!(
            tokens,
            [
                Token::Open,
                Token::Atom("foo"),
                Token::Quoted,
                Token::Atom("bar"),
                Token::Close
            ]
        );
        assert_eq!(
            Tokens {
                text: "\"unterminated (",
                pos: 0
            }
            .collect::<Vec<_>>(),
            [Token::Quoted]
        );
    }

    #[test]
    #[ignore = "optional local plat_sepolicy.cil performance check"]
    fn cil_real_policy() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "../../research/image/unpacked-check/blobs/ef/ef25bb9f1d895514bbe50a9f5b32e198b7bd519fd1b8edcd4523f53a8415a5fd",
        );
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("optional policy blob absent");
                return;
            }
            Err(error) => panic!("reading policy: {error}"),
        };
        let start = std::time::Instant::now();
        let table = ClassTable::from_cil(&[&text]);
        let elapsed = start.elapsed();
        eprintln!("classes={} elapsed={elapsed:?}", table.classes().len());
        for name in ["process", "service_manager", "file"] {
            let class = table.by_name(name).expect("standard class");
            eprintln!("{name}: index={} perms={}", class.index, class.perms.len());
        }
        if !cfg!(debug_assertions) {
            assert!(elapsed < std::time::Duration::from_millis(200));
        }
    }

    #[test]
    fn status_wrap_does_not_write() {
        let words = std::array::from_fn::<_, 6, _>(|i| AtomicU32::new(i as u32 + 8));
        let page = StatusPage::new(&words);
        assert_eq!(page.words[0].load(Ordering::Relaxed), 8);
        page.init(false, false);
        assert_eq!(words[5].load(Ordering::Relaxed), 13);
    }

    #[test]
    #[should_panic]
    fn status_short_storage_panics() {
        StatusPage::new(&[]);
    }

    #[test]
    fn status_init_bytes() {
        let words = words();
        let page = StatusPage::new(&words);
        page.init(true, true);
        assert_eq!(
            page.bytes(),
            [1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]
        );
        page.init(false, false);
        assert_eq!(
            page.snapshot(),
            StatusSnapshot {
                version: 1,
                sequence: 0,
                enforcing: 0,
                policyload: 0,
                deny_unknown: 0
            }
        );
    }

    #[test]
    fn status_enforce_always_increments_sequence() {
        let words = words();
        let page = StatusPage::new(&words);
        page.init(false, true);
        page.set_enforcing(true);
        assert_eq!(
            page.snapshot(),
            StatusSnapshot {
                version: 1,
                sequence: 2,
                enforcing: 1,
                policyload: 0,
                deny_unknown: 1
            }
        );
        page.set_enforcing(true);
        assert_eq!(page.snapshot().sequence, 4);
    }

    #[test]
    fn status_policy_load_and_little_endian() {
        let words = words();
        let page = StatusPage::new(&words);
        page.init(true, false);
        page.policy_loaded(true);
        assert_eq!(
            page.snapshot(),
            StatusSnapshot {
                version: 1,
                sequence: 2,
                enforcing: 1,
                policyload: 1,
                deny_unknown: 1
            }
        );
        words[3].store(0x1234_5678, Ordering::Relaxed);
        assert_eq!(&page.bytes()[12..16], &[0x78, 0x56, 0x34, 0x12]);
    }

    #[test]
    fn status_counters_wrap() {
        let words = words();
        let page = StatusPage::new(&words);
        page.init(false, false);
        words[1].store(u32::MAX - 1, Ordering::Relaxed);
        words[3].store(u32::MAX, Ordering::Relaxed);
        page.policy_loaded(true);
        assert_eq!(page.snapshot().sequence, 0);
        assert_eq!(page.snapshot().policyload, 0);
    }

    #[test]
    fn status_concurrent_snapshots_are_coherent() {
        let words = words();
        let page = StatusPage::new(&words);
        page.init(false, false);
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                barrier.wait();
                for n in 1..=50_000 {
                    page.set_enforcing(n % 2 == 1);
                    page.policy_loaded(n % 2 == 1);
                }
            });
            barrier.wait();
            let mut last = page.snapshot();
            loop {
                let s = page.snapshot();
                assert_eq!(s.version, STATUS_VERSION);
                assert_eq!(s.sequence % 2, 0);
                assert!(s.sequence >= last.sequence);
                assert!(s.policyload >= last.policyload);
                let operations = s.sequence / 2;
                assert_eq!(s.policyload, operations / 2);
                assert_eq!(s.deny_unknown, s.policyload % 2);
                assert_eq!(s.enforcing, operations.div_ceil(2) % 2);
                if operations == 100_000 {
                    break;
                }
                last = s;
            }
        });
    }

    #[test]
    fn integers_accept_decimal_prefixes() {
        for (text, value) in [
            (b" \t\r\n\x0b\x0c+123tail".as_slice(), 123),
            (b"-12 99", -12),
            (b"0x10", 0),
            (b"-0", 0),
            (b"42\0junk", 42),
        ] {
            assert_eq!(parse_int(text), Ok(value));
        }
    }

    #[test]
    fn integers_limits_and_overflow() {
        assert_eq!(parse_int(b"2147483647!"), Ok(i32::MAX));
        assert_eq!(parse_int(b"-2147483648!"), Ok(i32::MIN));
        assert_eq!(parse_int(b"00000000000000000000000001"), Ok(1));
        for text in [
            "2147483648",
            "-2147483649",
            "99999999999999999999999999",
            "",
            " ",
            "+",
            "--1",
            "+ 1",
            "x1",
            "\0",
            "\u{a0}1",
        ] {
            assert_eq!(parse_int(text.as_bytes()), Err(libc::EINVAL), "{text:?}");
        }
    }

    #[test]
    fn contexts_retain_mls_categories() {
        for level in [
            "s0",
            "s0-s15:c0.c1023",
            "s0:c512,c768",
            "s0:c1,c2-s15:c0.c1023",
        ] {
            let text = format!("user_1:role.2:type3:{level}");
            let parsed = Context::parse(&text).expect("valid");
            assert_eq!(
                (parsed.user, parsed.role, parsed.ty, parsed.level),
                ("user_1", "role.2", "type3", Some(level))
            );
            assert_eq!(
                parsed.low_level(),
                Some(level.split('-').next().expect("low"))
            );
            assert!(context_valid(&text));
        }
        assert_eq!(Context::parse("u:r:t").expect("no level").low_level(), None);
    }

    #[test]
    fn contexts_reject_bad_fields() {
        for text in [
            "",
            "u:r",
            ":r:t",
            "u::t",
            "u:r:",
            "u:r:t:",
            "u-r:r:t",
            "u:r:ty-pe",
            "u:r:t:s0/1",
            "u:r:t:s0\n",
            "u:r:t\0",
            "ü:r:t",
            "u r:r:t",
            "u:r:t:s0+1",
        ] {
            assert!(Context::parse(text).is_none(), "{text:?}");
            assert!(!context_valid(text));
        }
    }

    #[test]
    fn strip_terminal_protocol_bytes() {
        for text in [
            b"u:r:t".as_slice(),
            b"u:r:t\0\0",
            b"u:r:t\n",
            b"u:r:t\0\0\n\0\0",
        ] {
            assert_eq!(strip_value(text), Ok("u:r:t"));
        }
        for text in [b"".as_slice(), b"\0\0", b"\0\n\0"] {
            assert_eq!(strip_value(text), Ok(""));
        }
        assert_eq!(strip_value(b"x\n\n"), Ok("x\n"));
        assert_eq!(strip_value(b" x \r\n"), Ok(" x \r"));
    }

    #[test]
    fn strip_rejects_interior_nul_and_invalid_utf8() {
        for text in [b"a\0b".as_slice(), b"\xff", b"a\0\n\n", b"\xc3\0"] {
            assert_eq!(strip_value(text), Err(libc::EINVAL));
        }
    }

    #[test]
    fn procattr_set_and_clear() {
        assert_eq!(procattr_value(b"u:r:t:s0\n\0"), Ok(Some("u:r:t:s0".into())));
        assert_eq!(procattr_value(b"\0\n\0"), Ok(None));
        assert_eq!(procattr_value(b""), Ok(None));
        for text in [
            b"invalid".as_slice(),
            b" u:r:t",
            b"u:r:t\n\n",
            b"u:r:t\0x",
            b"\xff",
        ] {
            assert_eq!(procattr_value(text), Err(libc::EINVAL));
        }
    }

    #[test]
    fn exec_domain_preserves_source_identity_and_full_level() {
        assert_eq!(
            exec_domain("u:r:kernel:s0", "u:object_r:init_exec:s0"),
            Some("u:r:init:s0".into())
        );
        assert_eq!(
            exec_domain(SOURCE, TARGET),
            Some("u:r:init:s0-s15:c0.c1023".into())
        );
        assert_eq!(
            exec_domain("other:role:old", TARGET),
            Some("other:role:init".into())
        );
    }

    #[test]
    fn exec_domain_rejects_bad_or_nonexec_labels() {
        for (source, target) in [
            ("bad", TARGET),
            (SOURCE, "bad"),
            (SOURCE, "u:object_r:_exec:s0"),
            ("u:r:init:s0", "u:object_r:system_file:s0"),
            (SOURCE, "u:r:init_exec_more"),
        ] {
            assert_eq!(exec_domain(source, target), None);
        }
    }

    #[test]
    fn compute_process_transitions() {
        assert_eq!(
            compute_context(Compute::Create, SOURCE, TARGET, "process"),
            "u:r:init:s0-s15:c0.c1023"
        );
        assert_eq!(
            compute_context(Compute::Relabel, SOURCE, TARGET, "process"),
            SOURCE
        );
        assert_eq!(
            compute_context(
                Compute::Create,
                SOURCE,
                "u:object_r:system_file:s0",
                "process"
            ),
            SOURCE
        );
    }

    #[test]
    fn compute_socket_and_member() {
        for kind in [Compute::Create, Compute::Relabel] {
            for class in ["socket", "unix_stream_socket", "tcp_socket"] {
                assert_eq!(compute_context(kind, SOURCE, TARGET, class), SOURCE);
            }
        }
        for class in ["process", "tcp_socket", "file"] {
            assert_eq!(
                compute_context(Compute::Member, SOURCE, TARGET, class),
                TARGET
            );
        }
    }

    #[test]
    fn compute_objects_use_source_low_level() {
        for kind in [Compute::Create, Compute::Relabel] {
            assert_eq!(
                compute_context(kind, SOURCE, TARGET, "file"),
                "u:object_r:init_exec:s0"
            );
            assert_eq!(
                compute_context(kind, "a:b:c:s0:c1,c2-s1:c3", TARGET, "dir"),
                "a:object_r:init_exec:s0:c1,c2"
            );
            assert_eq!(
                compute_context(kind, "a:b:c", TARGET, "file"),
                "a:object_r:init_exec"
            );
        }
    }

    #[test]
    fn compute_invalid_contexts_fall_back_to_target() {
        for kind in [Compute::Create, Compute::Relabel, Compute::Member] {
            assert_eq!(compute_context(kind, "bad", TARGET, "process"), TARGET);
            assert_eq!(compute_context(kind, SOURCE, "bad", "file"), "bad");
        }
    }

    #[test]
    fn access_optional_mask_and_nul_termination() {
        let req = parse_access(b" \tu:r:s:s0\nu:object_r:t:s0 65535\0 invalid").expect("access");
        assert_eq!(
            (
                req.scon.as_str(),
                req.tcon.as_str(),
                req.tclass,
                req.requested
            ),
            ("u:r:s:s0", "u:object_r:t:s0", 65535, None)
        );
        for (mask, expected) in [
            ("ff", 255),
            ("0x80000000", 0x8000_0000),
            ("0XFFFFFFFF", u32::MAX),
            ("0000", 0),
        ] {
            let req =
                parse_access(format!("u:r:s u:r:t 0 {mask} ignored").as_bytes()).expect("mask");
            assert_eq!(req.requested, Some(expected));
        }
    }

    #[test]
    fn access_rejects_bad_masks() {
        for mask in ["0x", "-1", "+1", "100000000", "xyz", "0xfg"] {
            assert!(matches!(
                parse_access(format!("u:r:s u:r:t 1 {mask}").as_bytes()),
                Err(libc::EINVAL)
            ));
        }
        assert!(matches!(
            parse_access(b"u:r:s u:r:t 1 \xff"),
            Err(libc::EINVAL)
        ));
    }

    #[test]
    fn requests_reject_missing_invalid_contexts_and_classes() {
        for text in [
            "",
            "u:r:s",
            "u:r:s u:r:t",
            "bad u:r:t 1",
            "u:r:s bad 1",
            "u:r:s u:r:t 65536",
            "u:r:s u:r:t -1",
            "u:r:s u:r:t +1",
            "u:r:s u:r:t 0x1",
            "u:r:s u:r:t 1a",
            "u:r:s\0 u:r:t 1",
            "u:r:s u:r:t 9999999999999999999999",
        ] {
            assert!(
                matches!(parse_access(text.as_bytes()), Err(libc::EINVAL)),
                "{text:?}"
            );
            assert!(
                matches!(parse_compute(text.as_bytes()), Err(libc::EINVAL)),
                "{text:?}"
            );
        }
        assert!(matches!(parse_compute(b"\xff u:r:t 1"), Err(libc::EINVAL)));
    }

    #[test]
    fn compute_request_ignores_object_name() {
        let req =
            parse_compute(b"u:r:s:s0 u:r:t:s0:c1,c2 00012 objname \xff\0ignored").expect("compute");
        assert_eq!(
            (req.scon.as_str(), req.tcon.as_str(), req.tclass),
            ("u:r:s:s0", "u:r:t:s0:c1,c2", 12)
        );
        assert_eq!(
            parse_compute(b"u:r:s u:r:t 0").expect("class zero").tclass,
            0
        );
    }

    #[test]
    fn access_answer_format() {
        assert_eq!(access_answer(0), "ffffffff ffffffff 0 0 0 0");
        assert_eq!(access_answer(123), "ffffffff ffffffff 0 0 123 0");
        assert_eq!(
            access_answer(u32::MAX),
            "ffffffff ffffffff 0 0 4294967295 0"
        );
    }

    #[test]
    fn context_answer_has_exactly_one_terminator() {
        assert_eq!(
            context_answer(b"u:r:t:s0\0\n\0\0"),
            Ok(b"u:r:t:s0\0".to_vec())
        );
        assert_eq!(context_answer(b"u:r:t"), Ok(b"u:r:t\0".to_vec()));
        for text in [
            b"".as_slice(),
            b"bad",
            b"u:r:t\0extra",
            b"u:r:t\n\n",
            b"\xff",
        ] {
            assert_eq!(context_answer(text), Err(libc::EINVAL));
        }
    }

    #[test]
    fn user_answer_empty_context_list() {
        for text in [
            b"u:r:t username".as_slice(),
            b" \tu:r:t:s0\nuser ignored",
            b"u:r:t user\0ignored",
        ] {
            assert_eq!(user_answer(text), Ok(b"0\0".to_vec()));
        }
        for text in [
            b"".as_slice(),
            b"u:r:t",
            b"bad user",
            b"u:r:t\0 user",
            b"\xff user",
        ] {
            assert_eq!(user_answer(text), Err(libc::EINVAL));
        }
    }
}
