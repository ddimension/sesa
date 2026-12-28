#!/usr/bin/env bash
# Layout harness for the GUI: builds the UI with the mock API (ui/src/lib/mockApi.ts), serves it
# locally, takes screenshots with headless Chrome and checks for overflow.
# Usage: scripts/gui-screenshots.sh [LABEL]      (LABEL: output subfolder, default "after")
# Env:   SCRATCH  output root (default ${TMPDIR:-/tmp}/sesa-gui-shots)
#        SKIP_BUILD=1  reuse the previous mock build
#        ONLY=PATTERN  only the views whose name contains PATTERN (e.g. ONLY=inbox-bulk)
# Output: $SCRATCH/gui-shots/LABEL/*.png; exit code 1 if an overflow check fails.
# Checks (ui/src/lib/layoutCheck.ts): an open modal must fit the viewport (90vh, no horizontal overflow); no page-level scroll, approve/deny and footer controls
# inside the viewport (approval), main area inside the window (dashboard).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
LABEL="${1:-after}"
SCRATCH="${SCRATCH:-${TMPDIR:-/tmp}/sesa-gui-shots}"
OUT="$SCRATCH/gui-shots/$LABEL"
DIST="$SCRATCH/gui-shots/dist-mock"
# shellcheck source=scripts/env.sh
source "$SCRIPT_DIR/env.sh"
# shellcheck source=scripts/container.sh
source "$SCRIPT_DIR/container.sh"
R="$SESA_RELEASE_ROOT"
UI="${UI_DIR:-$PROJECT_DIR/crates/sesa-gui/ui}"   # UI_DIR: build another copy of the UI (e.g. for BEFORE shots)
CHROME="${CHROME:-google-chrome}"
mkdir -p "$OUT" "$DIST"

if [ "${SKIP_BUILD:-0}" != 1 ]; then
  IMAGE="sesa-build-gui:trixie"
  UI_MODULES="$R/cache/gui-node_modules"
  mkdir -p "$UI_MODULES" "$R/cache/npm" "$UI/node_modules"
  docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e npm_config_cache="$R/cache/npm" -e CI=true \
    -e VITE_SESA_MOCK=1 -e DIST="$DIST" \
    -v "$PROJECT_DIR:$PROJECT_DIR" -v "$R:$R" -v "$SCRATCH:$SCRATCH" \
    -v "$UI_MODULES:$UI/node_modules" -w "$UI" "$IMAGE" bash -c '
      set -euo pipefail
      [ -d node_modules/vite ] || npm ci --no-audit --no-fund
      npx vite build --outDir "$DIST" --emptyOutDir' >&2
fi

PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$DIST" >/dev/null 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true' EXIT
for _ in $(seq 50); do curl -fs "http://127.0.0.1:$PORT/index.html" >/dev/null 2>&1 && break; sleep 0.1; done
BASE="http://127.0.0.1:$PORT/index.html"

PAGES=(approvals status inbox grants agents hosts activity items servers settings)
KINDS=(access pairing reveal mismatch notcovered renew reprompt pick multi extend capture ssh sshsig sshfwd sshremote pickuri attach sendtext sendfile sendagent remote relaypair verify verifymany outscope notfound stale confirmuse confirmitem vault vaultremote workload workloadaccess container containerplain findings findingsrunning findingsfailed sshexec sshexecfindings)
FAIL=0
CHROME_UI_H="${CHROME_UI_H:-87}"
# Throwaway Chrome profile + cache outside $HOME: headless Chrome otherwise leaves a
# ~7 MB scoped_dir* profile per invocation in ~/.cache/google-chrome-headless.
CHROME_TMP="$(mktemp -d "${TMPDIR:-/tmp}/sesa-shots-chrome.XXXXXX")"
trap 'kill $SERVER 2>/dev/null || true; rm -rf "$CHROME_TMP"' EXIT
export XDG_CACHE_HOME="$CHROME_TMP/cache" XDG_CONFIG_HOME="$CHROME_TMP/config"
CHROME_FLAGS=(--headless=new --no-sandbox --disable-gpu --hide-scrollbars --virtual-time-budget=4000
  --user-data-dir="$CHROME_TMP/profile" --disk-cache-dir="$CHROME_TMP/cache" --no-first-run --no-default-browser-check)

# shot NAME W H QUERY
shot() {
  local name="$1" w="$2" h="$3" q="$4"
  if [ -n "${ONLY:-}" ] && [[ "$name" != *$ONLY* ]]; then return 0; fi
  h=$((h + CHROME_UI_H))   # headless Chrome reserves ~87px for its (invisible) UI; innerHeight == requested H
  "$CHROME" "${CHROME_FLAGS[@]}" --window-size="$w,$h" --screenshot="$OUT/$name.png" "$BASE?mock&$q" >/dev/null 2>&1 || true
  local dom res
  dom="$("$CHROME" "${CHROME_FLAGS[@]}" --window-size="$w,$h" --dump-dom "$BASE?mock&check&$q" 2>/dev/null || true)"
  res="$(printf '%s' "$dom" | grep -o 'data-sesa-check="[^>]*"' | head -1 | sed 's/^data-sesa-check="//; s/"$//; s/&quot;/"/g' || true)"
  if [ -z "$res" ]; then
    echo "FAIL $name: no check result" >&2; FAIL=1
  elif printf '%s' "$res" | grep -q '"ok":true'; then
    echo "ok   $name"
  else
    echo "FAIL $name: $res" >&2; FAIL=1
  fi
}

for theme in light dark; do
  for size in 680x820 520x560; do
    for k in "${KINDS[@]}"; do
      shot "approval-$k-$size-$theme" "${size%x*}" "${size#*x}" "view=approval&kind=$k&theme=$theme"
    done
    # field editor opened (only the tall window: the editor does not fit the small one without scrolling)
    if [ "$size" = 680x820 ]; then shot "approval-attach-editor-$size-$theme" "${size%x*}" "${size#*x}" "view=approval&kind=attach&editor&theme=$theme"; fi
    # P2.10b: item-less request with a chosen item: card, identity, login with linked fields; uri request with an item chosen
    # P2.12: result dialog of an approved Send (URL and password), also of a send without password
    shot "approval-sendresult-$size-$theme" "${size%x*}" "${size#*x}" "view=approval&kind=sendtext&sendresult&theme=$theme"
    # A1b (ADR 0036): the approval window with a request of this computer and one of the hub `office-hub` (source pill, queue of two), opened at either
    for focus in local hub; do
      shot "approval-unified-$focus-$size-$theme" "${size%x*}" "${size#*x}" "view=approval&kind=access&unified&focus=$focus&theme=$theme"
    done
    for c in card-1 id-1 lk-1 att-1; do
      shot "approval-pickchoose-$c-$size-$theme" "${size%x*}" "${size#*x}" "view=approval&kind=pick&choose=$c&theme=$theme"
    done
    shot "approval-pickuri-choose-lk-1-$size-$theme" "${size%x*}" "${size#*x}" "view=approval&kind=pickuri&choose=lk-1&theme=$theme"
  done
  for size in 1040x720 720x480; do
    for p in "${PAGES[@]}"; do
      shot "dash-$p-$size-$theme" "${size%x*}" "${size#*x}" "page=$p&theme=$theme"
    done
    # grant edit dialog: plain, and with the server error of the mock API (empty username field)
    shot "dash-grants-edit-$size-$theme" "${size%x*}" "${size#*x}" "page=grants&edit=grant-1&theme=$theme"
    shot "dash-grants-edit-error-$size-$theme" "${size%x*}" "${size#*x}" "page=grants&edit=grant-3&autosave&theme=$theme"
    # inbox (P2.7b): empty state, place dialogs (new org item, captured, agent-supplied, existing replace/add) and the daemon version banner
    shot "dash-inbox-empty-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&emptyinbox&theme=$theme"
    shot "dash-inbox-place-new-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&place=1&theme=$theme"
    shot "dash-inbox-place-supplied-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&place=3&theme=$theme"
    shot "dash-inbox-place-existing-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&place=4&theme=$theme"
    shot "dash-inbox-place-add-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&place=5&theme=$theme"
    # place dialog collection picker (P2.7c): one writable collection among read-only ones, none writable
    shot "dash-inbox-place-single-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&place=1&pl=single&theme=$theme"
    shot "dash-inbox-place-nowritable-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&place=1&pl=empty&theme=$theme"
    # new folder / new collection while placing (I1): inline name field, pending "(new)" collection, org without permission
    shot "dash-inbox-place-newfolder-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&place=1&pk=folder&theme=$theme"
    shot "dash-inbox-place-newcoll-field-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&place=1&pk=collection&theme=$theme"
    shot "dash-inbox-place-newcoll-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&place=1&pk=newcoll&theme=$theme"
    shot "dash-inbox-place-nocreate-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&place=1&pk=nocreate&theme=$theme"
    # confirm every use (I1): grant edit with the flag set, items page with the policy badge
    shot "dash-grants-edit-container-$size-$theme" "${size%x*}" "${size#*x}" "page=grants&edit=grant-3&theme=$theme"
    shot "dash-grants-edit-confirm-$size-$theme" "${size%x*}" "${size#*x}" "page=grants&edit=grant-2&theme=$theme"
    shot "dash-items-policy-$size-$theme" "${size%x*}" "${size#*x}" "page=items&select=Production&theme=$theme"
    # bulk review of the inbox (P2.13c): selection state, review table (highlighted rows), final report with a failure, bulk discard
    shot "dash-inbox-selected-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&sel=1,2,4,7,8&theme=$theme"
    shot "dash-inbox-bulk-review-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&sel=1,2,4,5,6,7,8,9&bulk=place&theme=$theme"
    shot "dash-inbox-bulk-report-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&sel=1,2,4,5,6,7,8,9&bulk=place&ack&autorun&bulkfail&theme=$theme"
    shot "dash-inbox-bulk-discard-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&sel=1,2,4,7,8&bulk=discard&theme=$theme"
    # agent access of the place dialogs (I2): until_placed preselection, no grant (auto_grant = off), mixed bulk hint
    shot "dash-inbox-place-agentaccess-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&place=1&ag=until_placed&theme=$theme"
    shot "dash-inbox-place-existing-agentaccess-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&place=4&theme=$theme"
    shot "dash-inbox-place-agentoff-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&place=1&ag=off&theme=$theme"
    shot "dash-inbox-bulk-agentaccess-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&sel=1,2,4,5&bulk=place&ag=until_placed&theme=$theme"
    # status page (G2): no relays/agents, version mismatch hint, 7 d window, Activity filtered by a problem counter
    shot "dash-status-empty-$size-$theme" "${size%x*}" "${size#*x}" "page=status&emptystatus&theme=$theme"
    shot "dash-status-mismatch-$size-$theme" "${size%x*}" "${size#*x}" "page=status&mismatch&window=7d&theme=$theme"
    # remote hosts (R1b): section with recorded remotes is the default status page; empty state, add dialog (input, plan with the ssh config diff, running, done, error), remove confirm
    shot "dash-status-noremotes-$size-$theme" "${size%x*}" "${size#*x}" "page=status&emptyremotes&theme=$theme"
    # hubs (H1b, ADR 0028; A1b, ADR 0036): the Hubs page (attachments: states attached / ssh down / key not enrolled / hub locked, none), the attach dialog
    # (wizard: input, plan with the ssh block, enroll with the command and the wait, done, error) and the unified view: this computer and the hub `office-hub` on every page
    # (`unified` attaches office-hub and an unreachable lab hub: source pills, filters, per-source error banner)
    shot "dash-hubs-list-$size-$theme" "${size%x*}" "${size#*x}" "page=hubs&theme=$theme"
    shot "dash-hubs-none-$size-$theme" "${size%x*}" "${size#*x}" "page=hubs&nohubs&theme=$theme"
    # resizable columns (lib/columns.ts): remembered widths (narrow Id/Name, wide Item) with ellipsis cells; default widths are the plain dash-grants shots
    shot "dash-grants-colwidths-$size-$theme" "${size%x*}" "${size#*x}" "page=grants&colwidths=grants:90,260,100,120,100,100,70,300,50,60,90,200&theme=$theme"
    for p in approvals status grants agents activity inbox items settings; do
      shot "dash-unified-$p-$size-$theme" "${size%x*}" "${size#*x}" "page=$p&unified&theme=$theme"
    done
    shot "dash-unified-status-hub-$size-$theme" "${size%x*}" "${size#*x}" "page=status&unified&scroll=hub&theme=$theme"
    shot "dash-unified-settings-hub-$size-$theme" "${size%x*}" "${size#*x}" "page=settings&unified&src=office-hub&theme=$theme"
    # U6: hosts page (list, empty, search, details, rekey confirmation), approvals page bulk deny confirmation
    shot "dash-hosts-empty-$size-$theme" "${size%x*}" "${size#*x}" "page=hosts&emptyhosts&theme=$theme"
    shot "dash-hosts-search-$size-$theme" "${size%x*}" "${size#*x}" "page=hosts&search=web&theme=$theme"
    shot "dash-hosts-detail-$size-$theme" "${size%x*}" "${size#*x}" "page=hosts&hostdetail&theme=$theme"
    shot "dash-hosts-rekey-$size-$theme" "${size%x*}" "${size#*x}" "page=hosts&rekey&rekeydlg&theme=$theme"
    shot "dash-approvals-bulkdeny-$size-$theme" "${size%x*}" "${size#*x}" "page=approvals&bulkdeny&theme=$theme"
    for st in input plan enroll done error; do
      shot "dash-hubs-attach-$st-$size-$theme" "${size%x*}" "${size#*x}" "page=hubs&attachhub=$st&theme=$theme"
    done
    # usability hints (U4): GUI restart banner, tray notice, locked hub (banner + Unlock all on the status page), setup check
    shot "dash-hint-restartgui-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&restartgui&theme=$theme"
    shot "dash-hint-notray-$size-$theme" "${size%x*}" "${size#*x}" "page=status&notray&theme=$theme"
    shot "dash-hint-hublocked-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&hublocked&theme=$theme"
    shot "dash-hint-hublocked-status-$size-$theme" "${size%x*}" "${size#*x}" "page=status&hublocked&scroll=hub&theme=$theme"
    shot "dash-hint-doctor-$size-$theme" "${size%x*}" "${size#*x}" "page=status&doctor&notray&theme=$theme"
    for st in input plan running done error; do
      shot "dash-remote-add-$st-$size-$theme" "${size%x*}" "${size#*x}" "page=status&addremote=$st&theme=$theme"
    done
    shot "dash-remote-remove-$size-$theme" "${size%x*}" "${size#*x}" "page=status&removeremote=build&theme=$theme"
    # held configuration change (S1b, ADR 0024): banner on another page, card at the top of the status page (also with a failed decision),
    # status page scrolled to the CLI approver card (S1a) and the --accept-config notice
    shot "dash-config-banner-$size-$theme" "${size%x*}" "${size#*x}" "page=approvals&configpending&theme=$theme"
    shot "dash-status-configpending-$size-$theme" "${size%x*}" "${size#*x}" "page=status&configpending&theme=$theme"
    shot "dash-status-approver-$size-$theme" "${size%x*}" "${size#*x}" "page=status&scroll=approver&theme=$theme"
    shot "dash-status-acceptflag-$size-$theme" "${size%x*}" "${size#*x}" "page=status&emptystatus&emptyremotes&theme=$theme"
    shot "dash-activity-filter-$size-$theme" "${size%x*}" "${size#*x}" "page=activity&filter=denied&theme=$theme"
    shot "dash-version-banner-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&mismatch&theme=$theme"
    # quick unlock + login with device (P2.9): PIN prompt (also after a wrong PIN), polkit/fingerprint
    # prompt (refused), method choice, fingerprint phrase to confirm on the other device, failure
    shot "dash-login-quick-pin-$size-$theme" "${size%x*}" "${size#*x}" "page=servers&login=work&theme=$theme"
    shot "dash-login-quick-wrongpin-$size-$theme" "${size%x*}" "${size#*x}" "page=servers&login=work&wrongpin&theme=$theme"
    shot "dash-login-quick-fprint-$size-$theme" "${size%x*}" "${size#*x}" "page=servers&login=work&qm=fprint&qfail&theme=$theme"
    shot "dash-login-choose-$size-$theme" "${size%x*}" "${size#*x}" "page=servers&login=shared&ls=choose&theme=$theme"
    shot "dash-login-device-$size-$theme" "${size%x*}" "${size#*x}" "page=servers&login=shared&ls=device&theme=$theme"
    shot "dash-login-device-failed-$size-$theme" "${size%x*}" "${size#*x}" "page=servers&login=shared&ls=failed&theme=$theme"
    # agent search scope editor (P2.13): nested collections/folders, recursive indicator, preview
    shot "dash-agents-scope-$size-$theme" "${size%x*}" "${size#*x}" "page=agents&scope=0&theme=$theme"
    shot "dash-agents-scope-empty-$size-$theme" "${size%x*}" "${size#*x}" "page=agents&scope=3&theme=$theme"
    # ssh-agent (P2.10, ADR 0012): ssh signing grant dialog, "unlock needed" banner
    shot "dash-grants-ssh-edit-$size-$theme" "${size%x*}" "${size#*x}" "page=grants&edit=grant-7&theme=$theme"
    shot "dash-settings-ssh-$size-$theme" "${size%x*}" "${size#*x}" "page=settings&scroll=ssh&theme=$theme"
    # settings editor (G1): section scrolled into view, unsaved changes (save bar), weakening confirm dialog, field errors from the backend, restore offer after cancel
    shot "dash-settings-section-$size-$theme" "${size%x*}" "${size#*x}" "page=settings&section=credential_helpers&theme=$theme"
    shot "dash-settings-dirty-$size-$theme" "${size%x*}" "${size#*x}" "page=settings&edit=lock.idle_lock_secs=30m,policy.require_reason=false&theme=$theme"
    shot "dash-settings-weaken-$size-$theme" "${size%x*}" "${size#*x}" "page=settings&weaken&edit=policy.allow_reveal=false,policy.max_grant_secs=7d,approver.cli_session=20m&autosave&theme=$theme"
    shot "dash-settings-error-$size-$theme" "${size%x*}" "${size#*x}" "page=settings&edit=policy.verify_max_per_hour=500,policy.default_renew_secs=2d&autosave&theme=$theme"
    shot "dash-settings-search-$size-$theme" "${size%x*}" "${size#*x}" "page=settings&search=reveal&theme=$theme"
    shot "dash-unlock-needed-$size-$theme" "${size%x*}" "${size#*x}" "page=approvals&unlock&theme=$theme"
    # new grant dialog (empty, and with an item chosen) and duplicate dialog
    shot "dash-grants-exec-edit-$size-$theme" "${size%x*}" "${size#*x}" "page=grants&edit=grant-6&theme=$theme"
    shot "dash-grants-new-$size-$theme" "${size%x*}" "${size#*x}" "page=grants&new&theme=$theme"
    shot "dash-grants-new-item-$size-$theme" "${size%x*}" "${size#*x}" "page=grants&new&pickitem&theme=$theme"
    # attachments (P2.11): grant with attachments, new grant on an item with attachments, inbox entries with attachments
    shot "dash-grants-edit-attach-$size-$theme" "${size%x*}" "${size#*x}" "page=grants&edit=grant-12&theme=$theme"
    shot "dash-grants-new-attach-$size-$theme" "${size%x*}" "${size#*x}" "page=grants&new&pickitem=TLS&theme=$theme"
    shot "dash-inbox-attach-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&search=certificate&theme=$theme"
    shot "dash-inbox-place-attach-existing-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&place=10&theme=$theme"
    shot "dash-inbox-place-attach-new-$size-$theme" "${size%x*}" "${size#*x}" "page=inbox&place=11&theme=$theme"
    # sends list (P2.12): section on the Grants page, empty state
    shot "dash-sends-$size-$theme" "${size%x*}" "${size#*x}" "page=grants&fewgrants&theme=$theme"
    shot "dash-sends-empty-$size-$theme" "${size%x*}" "${size#*x}" "page=grants&nosends&theme=$theme"
    # remote via SSH relay (P3.1): remote-bound / any-host grants, relay agent records, remote marker in the activity list
    shot "dash-grants-remote-edit-$size-$theme" "${size%x*}" "${size#*x}" "page=grants&edit=grant-13&theme=$theme"
    shot "dash-grants-anyhost-edit-$size-$theme" "${size%x*}" "${size#*x}" "page=grants&edit=grant-14&theme=$theme"
    shot "dash-grants-remote-dup-$size-$theme" "${size%x*}" "${size#*x}" "page=grants&dup=grant-13&theme=$theme"
    shot "dash-grants-remote-list-$size-$theme" "${size%x*}" "${size#*x}" "page=grants&remotelist&theme=$theme"
    shot "dash-agents-remote-$size-$theme" "${size%x*}" "${size#*x}" "page=agents&remotelist&theme=$theme"
    shot "dash-activity-remote-$size-$theme" "${size%x*}" "${size#*x}" "page=activity&remotelist&theme=$theme"
    # workload identity (H2, ADR 0029): grant with claim constraints in the list and the edit dialog, workload agent on the Agents page
    shot "dash-grants-claims-edit-$size-$theme" "${size%x*}" "${size#*x}" "page=grants&edit=grant-15&theme=$theme"
    shot "dash-agents-workload-$size-$theme" "${size%x*}" "${size#*x}" "page=agents&theme=$theme"
    shot "dash-grants-dup-$size-$theme" "${size%x*}" "${size#*x}" "page=grants&dup=grant-1&theme=$theme"
  done
done
echo "Screenshots: $OUT"
exit "$FAIL"
