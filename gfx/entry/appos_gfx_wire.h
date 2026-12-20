/*
 * Copyright 2026 The AppOS Authors
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
 *
 * The wire between an instance's kernel service (ukernel/service/src/gfxhost.rs) and the
 * shell App's graphics backend (appos_gfx.cpp). The App listens on an abstract unix
 * stream socket named by APPOS_GFX_HOST; it accepts only its own uid (SO_PEERCRED).
 * ukernel/service/src/gfxwire.rs mirrors every #define here and a test reads this file.
 *
 * Every connection starts with one 16-byte header: u32 magic, u32 kind, u64 arg.
 *   CONTROL: arg = instance token (the service's pid). The header's sendmsg carries one
 *            fd, the instance's address_space area memfd. Then 32-byte records both
 *            ways: u32 type, u32 0, u64 a, u64 b, u64 c. The App's first record is HELLO.
 *   PIPE:    arg = instance token. Then the guest's `opengles` bytes, raw, both ways.
 *   QUERY:   arg = n points (<= APPOS_GFX_QUERY_POINTS), then n pairs of i32 x, i32 y in
 *            Surface pixels. The App answers u32 length, then that much JSON, and closes.
 *   GESTURE: arg = n steps (<= APPOS_GFX_GESTURE_STEPS), then n × {i32 op, i32 a, i32 b,
 *            i32 ms}: the App plays them as touches and keys of its own window, through
 *            the same handlers a finger or key does (M4-01), waiting ms after each. op is
 *            an APPOS_GFX_GESTURE_* (a, b Surface pixels; for KEY a = KeyEvent keycode).
 *            The App answers i32 steps played or -errno, and closes.
 * All integers little-endian.
 */
#ifndef APPOS_GFX_WIRE_H
#define APPOS_GFX_WIRE_H

#define APPOS_GFX_MAGIC 0x58464741u          /* "AGFX" */
#define APPOS_GFX_HEADER_SIZE 16
#define APPOS_GFX_RECORD_SIZE 32
#define APPOS_GFX_QUERY_POINTS 32

#define APPOS_GFX_KIND_CONTROL 1
#define APPOS_GFX_KIND_PIPE 2
#define APPOS_GFX_KIND_QUERY 3
#define APPOS_GFX_KIND_GESTURE 4
#define APPOS_GFX_GESTURE_STEPS 64

#define APPOS_GFX_GESTURE_DOWN 0
#define APPOS_GFX_GESTURE_MOVE 1
#define APPOS_GFX_GESTURE_UP 2
#define APPOS_GFX_GESTURE_KEY 3

/* service -> App */
#define APPOS_GFX_REC_TRIGGER_WAIT 1         /* a glsync, b sync thread, c wait id */
#define APPOS_GFX_REC_PROCESS_CREATE 2       /* a puid */
#define APPOS_GFX_REC_PROCESS_CLEANUP 3      /* a puid */
#define APPOS_GFX_REC_CB_CLOSE 4             /* a ColorBuffer handle */
/* App -> service */
#define APPOS_GFX_REC_HELLO 16               /* a 0 or -errno, b APPOS_GFX_HELLO_* bits */
#define APPOS_GFX_REC_TIMELINE_INC 17        /* a wait id, b count */
#define APPOS_GFX_REC_DISPLAY 18             /* right after HELLO: a width, b height, c density dpi */
#define APPOS_GFX_REC_INPUT 19               /* a N<<32 | type<<16 | code, b value (i32, sign-extended): one
                                              * event of /dev/input/eventN; SYN_REPORT ends a batch (M4-01) */

#define APPOS_GFX_HELLO_GLES 1               /* the renderer is up with GLES emulation */
#define APPOS_GFX_HELLO_NATIVE_SYNC 2        /* ANDROID_EMU_native_sync_v2 is offered */

#endif
