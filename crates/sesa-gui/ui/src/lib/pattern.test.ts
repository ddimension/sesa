import { describe, expect, it } from 'vitest';
import { choiceAvailable, patternBlocked, defaultChoice, exactIssue, exactNote, commandPatternMatch, globMatch, isSshCommandString, patternSuggestions, resolvePattern, sshHostPattern, sshSuInfo } from './pattern';

describe('command patterns', () => {
  it('suggests exact command and first word + " *"', () => {
    expect(patternSuggestions('npm run build')).toEqual({ exact: 'npm run build', first: 'npm *' });
    expect(patternSuggestions('ls')).toEqual({ exact: 'ls' });
    expect(patternSuggestions(null)).toEqual({});
    expect(patternSuggestions('  ')).toEqual({});
  });
  it('resolves the choice to the pattern to send', () => {
    const c = "psql -c 'select 1'";
    expect(resolvePattern('any', c, '')).toBeUndefined();
    expect(resolvePattern('exact', c, '')).toBe(c);
    expect(resolvePattern('first', c, '')).toBe('psql *');
    expect(resolvePattern('first', 'ls', '')).toBe('ls');
    expect(resolvePattern('custom', c, '  git * ')).toBe('git *');
    expect(resolvePattern('custom', c, '  ')).toBeUndefined();
    expect(resolvePattern('exact', null, '')).toBeUndefined();
  });
  it('matches like the daemon glob (only * and ? are special)', () => {
    expect(globMatch('psql *', "psql -c 'select 1'")).toBe(true);
    expect(globMatch('psql *', 'mysql -e x')).toBe(false);
    expect(globMatch('a?c', 'abc')).toBe(true);
    expect(globMatch('a.c', 'abc')).toBe(false);
    expect(globMatch('ls (x)', 'ls (x)')).toBe(true);
  });
  it('builds the "this host" pattern for ssh and scp commands', () => {
    expect(sshHostPattern('ssh web1 uptime')).toBe('ssh web1 *');
    expect(sshHostPattern('ssh -i SHA256:abc -p 2222 root@web1 ls -l /')).toBe('ssh -i SHA256:abc -p 2222 root@web1 *');
    expect(sshHostPattern('ssh --password 0b0e7c64-0000-4000-8000-000000000001 web1 id')).toBe(
      'ssh --password 0b0e7c64-0000-4000-8000-000000000001 web1 *',
    );
    expect(sshHostPattern('scp-down -i SHA256:abc db1:/var/x /tmp/x')).toBe('scp-down -i SHA256:abc db1:*');
    expect(sshHostPattern('scp-up u@db1:/a /b')).toBe('scp-up u@db1:*');
    for (const bad of ['psql -c x', 'ssh web1', 'ssh web* ls', 'ssh w?b1 ls', 'ssh -i SHA256:a*c web1 ls', 'scp-up db*:/a /b', 'scp-up db1 /b', 'ssh @ ls', 'ssh -i', '']) {
      expect(sshHostPattern(bad), bad).toBeUndefined();
    }
  });
  it('offers and resolves the host choice, falling back to exact', () => {
    const c = 'ssh -i SHA256:A web1 uptime';
    expect(patternSuggestions(c)).toEqual({ exact: c, host: 'ssh -i SHA256:A web1 *' });
    expect(resolvePattern('host', c, '')).toBe('ssh -i SHA256:A web1 *');
    expect(resolvePattern('host', 'ls -l', '')).toBe('ls -l');
  });
  it('the host pattern does not cover other hosts, keys, users or ports', () => {
    const pat = sshHostPattern('ssh -i SHA256:A -p 2222 root@web1 ls')!;
    expect(globMatch(pat, 'ssh -i SHA256:A -p 2222 root@web1 df -h')).toBe(true);
    for (const other of [
      'ssh -i SHA256:B -p 2222 root@web1 df',
      'ssh -p 2222 root@web1 df',
      'ssh -i SHA256:A -p 22 root@web1 df',
      'ssh -i SHA256:A -p 2222 bob@web1 df',
      'ssh -i SHA256:A -p 2222 root@web10 df',
    ]) expect(globMatch(pat, other), other).toBe(false);
    expect(globMatch('ssh web1 *', 'ssh web10 x')).toBe(false);
  });
});

describe('default choice', () => {
  it('limits a request with a command to exactly that command', () => {
    expect(defaultChoice('psql -c "select 1"')).toBe('exact');
    expect(defaultChoice('  ')).toBe('any');
    expect(defaultChoice(null)).toBe('any');
    expect(defaultChoice(undefined)).toBe('any');
  });
});

describe('exact pattern safety (the glob has no escaping)', () => {
  const wild = "psql -c 'select * from users'";
  it('offers and preselects "exactly" only for a plain single-line command up to 512 bytes', () => {
    expect(exactIssue("psql -c 'select 1'")).toBeNull();
    expect(exactIssue(wild)).toMatch(/wildcard/);
    expect(exactIssue('ls ?')).toMatch(/wildcard/);
    expect(exactIssue('echo a\necho b')).toMatch(/several lines/);
    expect(exactIssue('a\rb')).toMatch(/several lines/);
    expect(exactIssue('x'.repeat(512))).toBeNull();
    expect(exactIssue('x'.repeat(513))).toMatch(/512/);
    expect(exactIssue('\u00e4'.repeat(257))).toMatch(/512/);
    expect(defaultChoice(wild)).toBe('any');
    expect(defaultChoice('a\nb')).toBe('any');
    expect(patternSuggestions(wild).exact).toBeUndefined();
    expect(patternSuggestions(wild).first).toBe('psql *');
    expect(exactNote(wild)).toMatch(/approve once or give a pattern/);
    expect(exactNote('ls')).toBeNull();
  });
  it('an unavailable "exactly" is blocked and never resolves to a wider pattern', () => {
    expect(choiceAvailable('exact', wild)).toBe(false);
    expect(choiceAvailable('exact', 'ls')).toBe(true);
    expect(choiceAvailable('any', wild)).toBe(true);
    expect(resolvePattern('exact', wild, '')).toBeUndefined();
  });
  it('keep sends the current pattern of the grant', () => {
    expect(resolvePattern('keep', 'psql x', '', 'psql *')).toBe('psql *');
    expect(resolvePattern('keep', 'psql x', '', null)).toBeUndefined();
  });
  it('offers no first-word pattern for ssh / scp commands', () => {
    for (const c of ['ssh web1 uptime', 'scp-up u@h:/a /b', 'scp-down h:/a /b'])
      expect(patternSuggestions(c).first, c).toBeUndefined();
    expect(patternSuggestions('sshfs a b').first).toBe('sshfs *');
  });
});

describe('commandPatternMatch (mirror of command_pattern_match in sesa-core)', () => {
  const m = commandPatternMatch;
  it('detects ssh/scp strings', () => {
    expect(isSshCommandString('ssh web1 ls')).toBe(true);
    expect(isSshCommandString('scp-up a:/x /y')).toBe(true);
    expect(isSshCommandString('sshfs a b')).toBe(false);
    expect(isSshCommandString(null)).toBe(false);
  });
  it('matches ssh/scp token-aware', () => {
    expect(m('ssh *', 'ssh root@web1 -x')).toBe(true);
    expect(m('scp-up *', 'scp-up h:/a /b')).toBe(true);
    expect(m('scp-up *', 'scp-down h:/a /b')).toBe(false);
    expect(m('ssh web1 *', 'ssh web1 uptime')).toBe(true);
    expect(m('ssh web1 *', 'ssh web2 uptime')).toBe(false);
    expect(m('ssh web* *', 'ssh web2 uptime')).toBe(true);
    expect(m('ssh web1 *', 'ssh -i k web1 uptime')).toBe(false);
    expect(m('ssh -i k web1 *', 'ssh -i k web1 uptime')).toBe(true);
    expect(m('ssh -i k web1 *', 'ssh -i j web1 uptime')).toBe(false);
    expect(m('ssh --password p web1 *', 'ssh -i p web1 uptime')).toBe(false);
    expect(m('scp-down db1:/var/backups/* ./b/*', 'scp-down db1:/var/backups/a ./b/a')).toBe(true);
    expect(m('scp-down db1:/var/backups/* ./b/*', 'scp-down db2:/var/backups/a ./b/a')).toBe(false);
  });
  it('destination glob covers only the host part', () => {
    expect(m('ssh web* *', 'ssh webroot@evil.host x')).toBe(false);
    expect(m('ssh *.example.org uptime', 'ssh root@a.example.org uptime')).toBe(false);
    expect(m('ssh root@*.example.org uptime', 'ssh root@a.example.org uptime')).toBe(true);
    expect(m('ssh root@web1 *', 'ssh web1 x')).toBe(false);
    expect(m('ssh web1 *', 'ssh root@web1 x')).toBe(false);
    expect(m('ssh *@web1 *', 'ssh a@b@web1 x')).toBe(false);
    expect(m(sshHostPattern('ssh root@web1 ls')!, 'ssh root@web1 df')).toBe(true);
  });
  it('other commands use plain glob', () => {
    expect(m('psql *', 'psql -c x')).toBe(true);
    expect(m('psql *', 'mysql -c x')).toBe(false);
  });
});

describe('patternBlocked', () => {
  it('blocks until a choice is made or a custom pattern typed', () => {
    expect(patternBlocked(false, false, 'any', '')).toBe(false);
    expect(patternBlocked(true, false, 'custom', '')).toBe(true);
    expect(patternBlocked(true, false, 'custom', '  ')).toBe(true);
    expect(patternBlocked(true, false, 'custom', 'ls /var/log/*.gz')).toBe(false);
    expect(patternBlocked(true, true, 'exact', '')).toBe(false);
    expect(patternBlocked(true, false, 'exact', '')).toBe(true);
  });

  it('handles ssh-su strings like the Rust matcher (mirrored vectors of sesa-core)', () => {
    const m = commandPatternMatch;
    const c =
      'ssh-su -i SHA256:A -p 2222 deploy@web1 --su root --su-password 0b0e7c64-0000-4000-8000-000000000001 systemctl restart nginx';
    expect(isSshCommandString('ssh-su web1 --su root id')).toBe(true);
    const pat = sshHostPattern(c)!;
    expect(pat).toBe(
      'ssh-su -i SHA256:A -p 2222 deploy@web1 --su root --su-password 0b0e7c64-0000-4000-8000-000000000001 *',
    );
    expect(m(pat, c)).toBe(true);
    const id = '0b0e7c64-0000-4000-8000-000000000001';
    expect(m(pat, `ssh-su -i SHA256:A -p 2222 deploy@web1 --su root --su-password ${id} df -h`)).toBe(true);
    expect(m(pat, `ssh-su -i SHA256:A -p 2222 deploy@web1 --su postgres --su-password ${id} df`)).toBe(false);
    expect(m(pat, `ssh-su -i SHA256:A -p 2222 other@web1 --su root --su-password ${id} df`)).toBe(false);
    expect(m(pat, 'ssh-su -i SHA256:A -p 2222 deploy@web1 --su root df')).toBe(false);
    expect(m(pat, `ssh-su -i SHA256:A -p 2222 deploy@web10 --su root --su-password ${id} df`)).toBe(false);
    expect(m('ssh-su web1 --su root *', 'ssh-su web1 --su rootx id')).toBe(false);
    expect(m('ssh-su web1 --su root *', 'ssh-su web1 --su root id')).toBe(true);
    expect(m('ssh-su web1 --su * id', 'ssh-su web1 --su root id')).toBe(true);
    expect(m('ssh-su web1 --su * id', 'ssh-su web1 --su root id; reboot')).toBe(false);
    expect(m('ssh-su web1 *', 'ssh-su web1 --su root id')).toBe(false);
    expect(m('ssh-su web1 --su root *', 'ssh-su web1 id')).toBe(false);
    expect(m('ssh-su web1 --su root *', 'ssh-su web2 --su root id')).toBe(false);
    // ssh and ssh-su never cover each other
    expect(m('ssh *', 'ssh-su web1 --su root id')).toBe(false);
    expect(m('ssh web1 *', 'ssh-su web1 --su root id')).toBe(false);
    expect(m('ssh-su *', 'ssh web1 id')).toBe(false);
    expect(m('ssh-su web1 --su root *', 'ssh web1 --su root id')).toBe(false);
    expect(m('ssh web1 --su root *', 'ssh-su web1 --su root id')).toBe(false);
    expect(m('ssh-su *', c)).toBe(true);
    expect(m('ssh-su *', 'ssh-su web1 --su root id')).toBe(true);
    // malformed / glob in the kept part
    expect(sshHostPattern('ssh-su web1 id')).toBeUndefined();
    expect(sshHostPattern('ssh-su web1 --su root')).toBeUndefined();
    expect(sshHostPattern('ssh-su web1 --su ro*t id')).toBeUndefined();
    expect(sshHostPattern('ssh-su web1 --su root id')).toBe('ssh-su web1 --su root *');
    // no first-word suggestion (it would cover every host and su user)
    expect(patternSuggestions('ssh-su web1 --su root id').first).toBeUndefined();
  });

  it('shows ssh user, su user and command of an ssh-su string', () => {
    expect(sshSuInfo('ssh-su -p 2222 deploy@web1 --su root --su-password 0b0e7c64-0000-4000-8000-000000000001 systemctl restart x')).toEqual({
      sshUser: 'deploy',
      host: 'web1',
      suUser: 'root',
      suPassword: true,
      command: 'systemctl restart x',
    });
    expect(sshSuInfo('ssh-su web1 --su postgres psql -c x')).toEqual({
      sshUser: null,
      host: 'web1',
      suUser: 'postgres',
      suPassword: false,
      command: 'psql -c x',
    });
    expect(sshSuInfo('ssh web1 --su root id')).toBeUndefined();
    expect(sshSuInfo('ssh-su web1 id')).toBeUndefined();
  });
});
