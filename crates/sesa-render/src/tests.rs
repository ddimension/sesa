use super::*;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

const PW: &str = "dummy-p@ss\"w'\\ord\n{{x}} é";

struct Env {
    rt: tempfile::TempDir,
    cwd: tempfile::TempDir,
}
fn env() -> Env {
    Env {
        rt: tempfile::tempdir().unwrap(),
        cwd: tempfile::tempdir().unwrap(),
    }
}
fn vals() -> Vec<(String, String)> {
    vec![
        ("DB_PASS".into(), PW.into()),
        ("USER_X".into(), "alice".into()),
    ]
}
fn tpl(env: &Env, name: &str, body: &str) -> PathBuf {
    let p = env.cwd.path().join(name);
    fs::write(&p, body).unwrap();
    p
}
fn spec(t: PathBuf, target: Option<PathBuf>) -> RenderSpec {
    RenderSpec {
        template: t,
        target,
    }
}
fn render(env: &Env, specs: &[RenderSpec]) -> Result<Rendered> {
    Rendered::create(
        specs,
        &vals(),
        env.cwd.path(),
        Some(env.rt.path().to_owned()),
    )
}
fn content(r: &Rendered) -> String {
    fs::read_to_string(&r.placeholders()[0].1).unwrap()
}

#[test]
fn filters_and_escapes() {
    let env = env();
    let t = tpl(
        &env,
        "a.conf",
        "r={{DB_PASS}}|j={{ DB_PASS | json }}|y={{DB_PASS|yaml}}|s={{ DB_PASS | shell }}|u={{DB_PASS | url}} {{{{literal}}}}",
    );
    let r = render(&env, &[spec(t, None)]).unwrap();
    let c = content(&r);
    assert!(c.contains(&format!("r={PW}|")));
    assert!(c.contains(r#"j="dummy-p@ss\"w'\\ord\n{{x}} é"|"#));
    assert!(c.contains(r#"y="dummy-p@ss\"w'\\ord\n{{x}} é"|"#));
    assert!(c.contains(r"s='dummy-p@ss"));
    assert!(c.contains(r"w'\''\ord"));
    assert!(c.contains("u=dummy-p%40ss%22w%27%5Cord%0A%7B%7Bx%7D%7D%20%C3%A9 {{literal}}"));
}

#[test]
fn errors_never_leak_values() {
    let env = env();
    let bad = tpl(&env, "b", "x {{ NOPE }}");
    let err = render(&env, &[spec(bad, None)]).unwrap_err().to_string();
    assert!(err.contains("NOPE") && !err.contains("dummy-p@ss") && !err.contains("alice"));
    let f = tpl(&env, "f", "{{ DB_PASS | rot13 }}");
    assert!(
        render(&env, &[spec(f, None)])
            .unwrap_err()
            .to_string()
            .contains("unknown filter")
    );
    let u = tpl(&env, "u", "line1\n{{ DB_PASS");
    assert!(
        render(&env, &[spec(u, None)])
            .unwrap_err()
            .to_string()
            .contains(":2:")
    );
    let n = tpl(&env, "n", "{{ 1bad }}");
    assert!(render(&env, &[spec(n, None)]).is_err());
    assert!(!env.rt.path().join("sesa").exists());
}

#[test]
fn check_templates_works() {
    let env = env();
    let t = tpl(&env, "a", "{{ A }} {{ B | json }}");
    let s = [spec(t, None)];
    check_templates(&s, &["A".into(), "B".into()]).unwrap();
    assert!(check_templates(&s, &["A".into()]).is_err());
    assert_eq!(template_names(&s), ["a"]);
}

#[test]
fn parse_spec() {
    let s = RenderSpec::parse("t.tpl:out/c.conf").unwrap();
    assert_eq!(s.target.as_deref(), Some(Path::new("out/c.conf")));
    assert_eq!(s.name(), "c.conf");
    assert_eq!(RenderSpec::parse("t.tpl").unwrap().target, None);
    assert_eq!(RenderSpec::parse("t.tpl:").unwrap().target, None);
    assert!(RenderSpec::parse(":x").is_err());
}

#[cfg(unix)]
#[test]
fn perms_and_cleanup() {
    let env = env();
    let t = tpl(&env, "a.conf", "{{USER_X}}");
    let mut r = render(&env, &[spec(t.clone(), None)]).unwrap();
    let (name, path) = r.placeholders().remove(0);
    assert_eq!(name, "a.conf");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let dir = path.parent().unwrap().to_owned();
    assert_eq!(
        fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(dir.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), "alice");
    r.cleanup();
    r.cleanup();
    assert!(!dir.exists());
    let r2 = render(&env, &[spec(t, None)]).unwrap();
    let p2 = r2.placeholders()[0].1.clone();
    drop(r2);
    assert!(!p2.exists());
}

#[cfg(unix)]
#[test]
fn symlink_targets() {
    let env = env();
    let t = tpl(&env, "a.conf", "{{USER_X}}");
    let link = env.cwd.path().join("out.conf");
    let mut r = render(&env, &[spec(t.clone(), Some(PathBuf::from("out.conf")))]).unwrap();
    assert_eq!(r.placeholders()[0].0, "out.conf");
    assert_eq!(fs::read_to_string(&link).unwrap(), "alice");
    // stale own link replaced while the first run is still "stale"
    let r2 = render(&env, &[spec(t.clone(), Some(link.clone()))]).unwrap();
    // old run's cleanup must not remove the new link
    r.cleanup();
    assert!(fs::symlink_metadata(&link).is_ok());
    drop(r2);
    assert!(fs::symlink_metadata(&link).is_err());
    // regular file refused
    fs::write(&link, "mine").unwrap();
    let err = render(&env, &[spec(t.clone(), Some(link.clone()))])
        .unwrap_err()
        .to_string();
    assert!(err.contains("not a symlink"));
    assert_eq!(fs::read_to_string(&link).unwrap(), "mine");
    assert!(
        !env.rt
            .path()
            .join("sesa/render")
            .read_dir()
            .unwrap()
            .any(|_| true)
    );
    fs::remove_file(&link).unwrap();
    // foreign symlink refused
    std::os::unix::fs::symlink("/etc/hostname", &link).unwrap();
    assert!(render(&env, &[spec(t.clone(), Some(link.clone()))]).is_err());
    assert!(fs::symlink_metadata(&link).is_ok());
    fs::remove_file(&link).unwrap();
    // missing parent
    assert!(render(&env, &[spec(t, Some(env.cwd.path().join("nodir/x")))]).is_err());
}

/// Windows: owner-only DACLs; a symbolic link target may be refused without Developer Mode.
#[cfg(windows)]
#[test]
fn perms_cleanup_and_targets() {
    let env = env();
    let t = tpl(&env, "a.conf", "{{USER_X}}");
    let mut r = render(&env, &[spec(t.clone(), None)]).unwrap();
    let path = r.placeholders()[0].1.clone();
    let dir = path.parent().unwrap().to_owned();
    for p in [&path, &dir, dir.parent().unwrap()] {
        private::check_private(p).unwrap();
    }
    assert_eq!(fs::read_to_string(&path).unwrap(), "alice");
    r.cleanup();
    r.cleanup();
    assert!(!dir.exists());
    let link = env.cwd.path().join("out.conf");
    // Wine creates the symbolic link but cannot open a file through it: this part needs real
    // Windows.
    if std::env::var_os("WINEPREFIX").is_some() {
        return;
    }
    match render(&env, &[spec(t.clone(), Some(link.clone()))]) {
        Ok(r) => {
            assert_eq!(fs::read_to_string(&link).unwrap(), "alice");
            drop(r);
            assert!(fs::symlink_metadata(&link).is_err());
        }
        Err(e) => assert!(e.to_string().contains("Developer Mode"), "{e}"),
    }
    fs::write(&link, "mine").unwrap();
    assert!(render(&env, &[spec(t, Some(link.clone()))]).is_err());
    assert_eq!(fs::read_to_string(&link).unwrap(), "mine");
}

#[test]
fn drive_letters_do_not_split_the_spec() {
    let s = RenderSpec::parse(r"C:\t\a.tpl:C:\out\b.conf").unwrap();
    if cfg!(windows) {
        assert_eq!(s.template, Path::new(r"C:\t\a.tpl"));
        assert_eq!(s.target.as_deref(), Some(Path::new(r"C:\out\b.conf")));
    } else {
        assert_eq!(s.template, Path::new("C"));
    }
}

#[test]
fn argv_substitution() {
    let env = env();
    let t = tpl(&env, "a.conf", "x");
    let r = render(&env, &[spec(t, None)]).unwrap();
    let p = r.placeholders()[0].1.to_string_lossy().into_owned();
    let out = r.substitute_argv(&[
        "--cfg={{file:a.conf}}".into(),
        "{{file:zzz}}".into(),
        "$HOME".into(),
    ]);
    assert_eq!(
        out,
        [format!("--cfg={p}"), "{{file:zzz}}".into(), "$HOME".into()]
    );
}

#[test]
fn runtime_dir_required_and_tmpfs_warning() {
    let env = env();
    let t = tpl(&env, "a", "x");
    let s = [spec(t, None)];
    assert!(Rendered::create(&s, &vals(), env.cwd.path(), Some("rel".into())).is_err());
    let r = Rendered::create_with(
        &s,
        &vals(),
        env.cwd.path(),
        Some(env.rt.path().into()),
        &|_| Some(false),
    )
    .unwrap();
    assert_eq!(r.warnings().len(), 1);
    let r = Rendered::create_with(
        &s,
        &vals(),
        env.cwd.path(),
        Some(env.rt.path().into()),
        &|_| Some(true),
    )
    .unwrap();
    assert!(r.warnings().is_empty());
    assert!(is_memfs_magic(0x0102_1994) && !is_memfs_magic(1));
}

// Setting the modification time of a directory needs a Unix file handle; Windows: see
// `files::windows_tests`.
#[cfg(unix)]
#[test]
fn sweep() {
    let env = env();
    let base = env.rt.path().join("sesa/render");
    fs::create_dir_all(&base).unwrap();
    let old = base.join("0".repeat(32));
    let new = base.join("1".repeat(32));
    let other = base.join("keep-me");
    for d in [&old, &new, &other] {
        fs::create_dir(d).unwrap();
        fs::write(d.join("f"), "x").unwrap();
    }
    let f = fs::File::open(&old).unwrap();
    f.set_modified(SystemTime::now() - Duration::from_secs(7200))
        .unwrap();
    let f = fs::File::open(&other).unwrap();
    f.set_modified(SystemTime::now() - Duration::from_secs(7200))
        .unwrap();
    assert_eq!(sweep_stale(env.rt.path(), Duration::from_secs(3600)), 1);
    assert!(!old.exists() && new.exists() && other.exists());
}
