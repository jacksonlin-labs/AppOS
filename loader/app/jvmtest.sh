#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
cd -- "$ROOT"
if [[ -z "${JAVA_HOME:-}" && -x /usr/libexec/java_home ]]; then
    JAVA_HOME=$(/usr/libexec/java_home)
fi
: "${JAVA_HOME:?Set JAVA_HOME to a JDK}"
CLASSES=loader/out/jvmtest/classes
mkdir -p "$CLASSES"
SOURCES=(loader/app/src/com/jacksonlin/labs/appos/Fetch.java
         loader/app/src/com/jacksonlin/labs/appos/ZipCheck.java
         loader/app/src/com/jacksonlin/labs/appos/ApkCheck.java
         loader/app/src/com/jacksonlin/labs/appos/InstallText.java
         loader/app/src/com/jacksonlin/labs/appos/Install.java
         loader/app/src/com/jacksonlin/labs/appos/LicenseCheck.java
         loader/app/src/com/jacksonlin/labs/appos/Exclusive.java
         loader/app/src/com/jacksonlin/labs/appos/Wizard.java
         loader/app/src/com/jacksonlin/labs/appos/SelfCheck.java
         loader/app/src/com/jacksonlin/labs/appos/DataWipe.java
         loader/app/src/com/jacksonlin/labs/appos/DiagBundle.java
         loader/app/src/com/jacksonlin/labs/appos/Ctl.java
         loader/app/src/com/jacksonlin/labs/appos/Catalog.java
         loader/app/src/com/jacksonlin/labs/appos/Systems.java
         loader/app/src/com/jacksonlin/labs/appos/Migrate.java
         loader/app/src/com/jacksonlin/labs/appos/BootStages.java
         loader/app/src/com/jacksonlin/labs/appos/RunRecord.java
         loader/app/src/com/jacksonlin/labs/appos/RepoLinks.java
         loader/app/src/com/jacksonlin/labs/appos/IssueLink.java
         loader/app/src/com/jacksonlin/labs/appos/DevMode.java
         loader/app/src/com/jacksonlin/labs/appos/Appearance.java
         loader/app/src/com/jacksonlin/labs/appos/AgentProto.java
         loader/app/src/com/jacksonlin/labs/appos/AgentPlan.java
         loader/app/src/com/jacksonlin/labs/appos/ClipboardSync.java
         loader/app/src/com/jacksonlin/labs/appos/adb/*.java)
while IFS= read -r -d '' file; do SOURCES+=("$file"); done < <(find loader/app/test -name '*.java' -print0)
# M6-07: Ctl.java holds the Android transport beside its pure frame layer, so javac sees
# android.jar. The tests call only the pure part; the stubs on the run classpath only let
# the classes load.
source tools/android-env.sh
"$JAVA_HOME/bin/javac" -source 8 -target 8 -Xlint:-options -encoding UTF-8 -d "$CLASSES" \
    -classpath "$APPOS_JAR" "${SOURCES[@]}"
"$JAVA_HOME/bin/java" -cp "$CLASSES:$APPOS_JAR" com.jacksonlin.labs.appos.JvmTests "$ROOT/loader/app/test/fixtures" "$@"
