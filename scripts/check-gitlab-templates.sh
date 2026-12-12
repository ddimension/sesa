#!/usr/bin/env bash
# Offline validation of the GitLab CI template, component and examples in contrib/gitlab.
#   scripts/check-gitlab-templates.sh                    parse and check structure (needs python3 + PyYAML for the full check)
#   scripts/check-gitlab-templates.sh --extract FILE JOB print the shell script of JOB (extends chain resolved, before_script +
#                                                        script) so that a test can run exactly what the job runs
# A real lint needs a GitLab server (`glab ci lint`, project CI lint API) or gitlab-ci-local; neither is used here.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if ! python3 -c 'import yaml' >/dev/null 2>&1; then
  if [ "${1:-}" = "--extract" ]; then echo "check-gitlab-templates: PyYAML is required for --extract" >&2; exit 1; fi
  echo "check-gitlab-templates: PyYAML not available, minimal check only (no tabs, script: present, files non-empty)"
  rc=0
  for f in contrib/gitlab/templates/sesa.yml contrib/gitlab/component/templates/sesa.yml contrib/gitlab/component/.gitlab-ci.yml contrib/gitlab/examples/.gitlab-ci.yml; do
    [ -s "$f" ] || { echo "FAIL $f: missing or empty"; rc=1; continue; }
    if grep -qP '\t' "$f"; then echo "FAIL $f: tab character"; rc=1; fi
    grep -q 'script:' "$f" || { echo "FAIL $f: no script:"; rc=1; }
  done
  [ "$rc" = 0 ] && echo "check-gitlab-templates: minimal check ok (glab ci lint / gitlab-ci-local not used: need a GitLab server)"
  exit "$rc"
fi
exec python3 -I - "$ROOT" "$@" <<'PY'
import os, re, subprocess, sys, tempfile
import yaml

root, args = sys.argv[1], sys.argv[2:]

class Ref(list):
    pass

class L(yaml.SafeLoader):
    pass

L.add_constructor("!reference", lambda l, n: Ref(l.construct_sequence(n)))

def load(path):
    with open(path) as f:
        return list(yaml.load_all(f, Loader=L))

def merge(a, b):
    """GitLab merges hashes recursively; arrays and scalars of the child replace the parent's."""
    out = dict(a)
    for k, v in b.items():
        out[k] = merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out

def job_of(jobs, name, seen=()):
    """Job with its extends chain resolved (child keys replace parent keys) and !reference flattened."""
    j = dict(jobs[name])
    ext = j.pop("extends", None)
    if ext:
        base = {}
        for e in ([ext] if isinstance(ext, str) else ext):
            if e in seen:
                raise SystemExit(f"extends cycle at {e}")
            base = merge(base, job_of(jobs, e, seen + (name,)))
        j = merge(base, j)
    return j

def flat(jobs, items):
    out = []
    for it in items or []:
        if isinstance(it, Ref):
            tj = job_of(jobs, it[0])
            out += flat(jobs, tj.get(it[1], []))
        elif isinstance(it, list):
            out += flat(jobs, it)
        else:
            out.append(it)
    return out

def script_of(jobs, name):
    j = job_of(jobs, name)
    return "\n".join(flat(jobs, j.get("before_script")) + flat(jobs, j.get("script"))) + "\n"

tpl = "contrib/gitlab/templates/sesa.yml"
if args[:1] == ["--extract"]:
    docs = load(args[1])
    sys.stdout.write(script_of(docs[-1] if len(docs) == 1 else docs[-1], args[2]))
    sys.exit(0)

fails = []
def check(ok, msg):
    print(("PASS  " if ok else "FAIL  ") + msg)
    if not ok:
        fails.append(msg)

files = [tpl, "contrib/gitlab/component/templates/sesa.yml", "contrib/gitlab/component/.gitlab-ci.yml",
         "contrib/gitlab/examples/.gitlab-ci.yml"]
loaded = {}
for f in files:
    try:
        loaded[f] = load(os.path.join(root, f))
        check(True, f"{f} parses ({len(loaded[f])} document(s))")
    except Exception as e:
        check(False, f"{f} parses: {e}")
if fails:
    sys.exit(1)

# --- template
jobs = loaded[tpl][0]
for n in [".sesa", ".sesa-run", ".sesa-tofu", ".sesa-terraform", ".sesa-tofu-apply"]:
    check(n in jobs, f"template defines {n}")
check(jobs[".sesa"]["id_tokens"]["SESA_ID_TOKEN"]["aud"] == "$SESA_AUDIENCE", "template: .sesa requests SESA_ID_TOKEN with aud $SESA_AUDIENCE")
for n in [".sesa-run", ".sesa-tofu", ".sesa-terraform", ".sesa-tofu-apply"]:
    j = job_of(jobs, n)
    check("id_tokens" in j and j.get("script") and j.get("before_script"), f"template: {n} has id_tokens, before_script and script after extends")
check("--oidc-token-env SESA_ID_TOKEN" in script_of(jobs, ".sesa-run"), "template: .sesa-run uses --oidc-token-env SESA_ID_TOKEN (token never in argv)")
check("--vault-tcp" in script_of(jobs, ".sesa-tofu"), "template: .sesa-tofu uses --vault-tcp")
check(job_of(jobs, ".sesa-terraform")["variables"]["SESA_IAC"] == "terraform" and "SESA_VAULT_SOCKET" in job_of(jobs, ".sesa-terraform")["variables"], "template: .sesa-terraform overrides SESA_IAC and keeps the Vault socket")

# --- every job script is valid shell
def shell_ok(label, text):
    text = re.sub(r"\$\[\[\s*inputs\.[a-z_]+\s*\]\]", "x", text)
    r = subprocess.run(["sh", "-n"], input=text, text=True, capture_output=True)
    check(r.returncode == 0, f"{label}: script is valid sh ({r.stderr.strip()})" if r.returncode else f"{label}: script is valid sh")

for n in [".sesa", ".sesa-run", ".sesa-tofu", ".sesa-terraform", ".sesa-tofu-apply"]:
    shell_ok(f"template {n}", script_of(jobs, n))

# --- component
cdocs = loaded["contrib/gitlab/component/templates/sesa.yml"]
check(len(cdocs) == 2 and "spec" in cdocs[0], "component: spec document followed by one job document")
inputs = cdocs[0]["spec"]["inputs"]
check("default" not in inputs["audience"], "component: input audience is required (no default)")
for n in ["audience", "socket_path", "sesa_bin", "stage", "item", "map", "reason", "command"]:
    check(n in inputs, f"component: input {n} is declared")
raw = open(os.path.join(root, "contrib/gitlab/component/templates/sesa.yml")).read()
used = set(re.findall(r"\$\[\[\s*inputs\.([a-z_]+)\s*\]\]", raw.split("\n---\n", 1)[1]))
check(used <= set(inputs), f"component: every inputs.X used is declared (undeclared: {sorted(used - set(inputs))})")
check(set(inputs) <= used, f"component: every declared input is used (unused: {sorted(set(inputs) - used)})")
cj = cdocs[1]
cname = next(iter(cj))
body = cj[cname]
check(body["id_tokens"]["SESA_ID_TOKEN"]["aud"] == "$[[ inputs.audience ]]", "component: id_token aud comes from the audience input")
tj = job_of(jobs, ".sesa-run")
check(body["script"] == tj["script"], "component: script is identical to the template's .sesa-run")
check(body["before_script"] == jobs[".sesa"]["before_script"], "component: before_script is identical to the template's .sesa")
shell_ok("component job", script_of({cname: body}, cname))

# --- examples
ex = loaded["contrib/gitlab/examples/.gitlab-ci.yml"][0]
allj = dict(jobs)
for n, j in ex.items():
    if isinstance(j, dict) and ("script" in j or "extends" in j):
        allj[n] = j
        check(job_of(allj, n).get("script") is not None, f"examples: job {n} resolves to a script")
check("secrets" in ex["read-secret"] and ex["read-secret"]["secrets"]["DEPLOY_PASSWORD"]["token"] == "$VAULT_ID_TOKEN", "examples: pattern B uses secrets: vault: with token: $VAULT_ID_TOKEN")

# --- no secret-looking content, token never echoed
secret_re = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.|sesa_[A-Za-z0-9]{16,}|BEGIN [A-Z ]*PRIVATE KEY|glpat-[A-Za-z0-9_-]{10,}")
echo_re = re.compile(r"(echo|printf|cat)[^\n#]*\$\{?SESA_ID_TOKEN|--token[ =]")
for f in files + ["contrib/gitlab/component/README.md"]:
    t = open(os.path.join(root, f)).read()
    check(not secret_re.search(t), f"{f}: no secret-looking strings")
    check(not echo_re.search(t), f"{f}: the token is never echoed or passed in argv")

print("check-gitlab-templates: " + ("FAILED (%d)" % len(fails) if fails else "ok")
      + " (full lint needs a GitLab server: glab ci lint / gitlab-ci-local are not used)")
sys.exit(1 if fails else 0)
PY
