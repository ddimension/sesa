import { describe, expect, it } from 'vitest';
import { isDiscoveryCommand, isPasskeyCommand, choiceAvailable, patternBlocked, defaultChoice, exactIssue, exactNote, commandPatternMatch, globMatch, isSshCommandString, patternSuggestions, resolvePattern, sshForwardsAgent, sshHostPattern, sshRoute, sshSessionInfo, sessionTemplateLines, sshSuInfo, suChainText, SU_CHAIN_MAX, needsCommandPattern, onceBindsExactly } from './pattern';
import { mockPending } from './mockApi';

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
  it('handles the --proxy marker of ssh strings (ADR 0047)', () => {
    const c = 'ssh --proxy http://u:***@proxy:3128 web1 uptime';
    expect(sshHostPattern(c)).toBe('ssh --proxy http://u:***@proxy:3128 web1 *');
    expect(exactIssue(c)).toBeNull();
    expect(exactIssue('ssh web1 echo :***@')).not.toBeNull();
    expect(commandPatternMatch(c, c)).toBe(true);
    expect(commandPatternMatch('ssh --proxy http://u:***@proxy:3128 web1 *', c)).toBe(true);
    expect(commandPatternMatch('ssh web1 *', c)).toBe(false);
    expect(commandPatternMatch('ssh --proxy http://proxy* web1 *', 'ssh --proxy http://proxy:***@evil:3128 web1 id')).toBe(false);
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

describe('once binds exactly the request (ssh strings)', () => {
  const cmd = 'ssh root@192.0.2.1 set -e\ncp *.tmpl /etc/x\necho "* * * * *" >> /etc/crontabs/root';
  it('needs no pattern for a new once approval, but one to remember or extend', () => {
    expect(onceBindsExactly(cmd, 'once', false)).toBe(true);
    expect(onceBindsExactly(cmd, '1h', false)).toBe(false);
    expect(onceBindsExactly(cmd, 'once', true)).toBe(false);
    expect(onceBindsExactly('psql -c "select *"', 'once', false)).toBe(false);
    expect(needsCommandPattern(cmd, 'once', false, false)).toBe(false);
    expect(needsCommandPattern(cmd, '1h', false, false)).toBe(true);
    expect(needsCommandPattern(cmd, 'once', true, false)).toBe(true);
    expect(needsCommandPattern(cmd, '1h', true, true)).toBe(false);
    expect(needsCommandPattern('ls', '1h', false, false)).toBe(false);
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
      chain: [{ user: 'root', password: true }],
      command: 'systemctl restart x',
    });
    expect(sshSuInfo('ssh-su web1 --su postgres psql -c x')).toEqual({
      sshUser: null,
      host: 'web1',
      suUser: 'postgres',
      suPassword: false,
      chain: [{ user: 'postgres', password: false }],
      command: 'psql -c x',
    });
    expect(sshSuInfo('ssh web1 --su root id')).toBeUndefined();
    expect(sshSuInfo('ssh-su web1 id')).toBeUndefined();
  });

  it('su chains: every step binds (mirrored vectors of sesa-core su_chain_strings)', () => {
    const m = commandPatternMatch;
    const id = '0b0e7c64-0000-4000-8000-000000000001';
    const chain = "ssh-su technik@db1 --su root --su postgres psql -c 'select 1'";
    const withPw = `ssh-su technik@db1 --su root --su-password ${id} --su postgres psql -c 'select 1'`;
    const i = sshSuInfo(withPw)!;
    expect(i.suUser).toBe('postgres');
    expect(i.chain).toEqual([
      { user: 'root', password: true },
      { user: 'postgres', password: false },
    ]);
    expect(i.command).toBe("psql -c 'select 1'");
    expect(suChainText(i)).toBe('technik → root (su password from the vault) → postgres (no password) → command');
    expect(suChainText(sshSuInfo('ssh-su web1 --su root id')!)).toBe('');
    expect(suChainText(sshSuInfo('ssh-su web1 --su root --su postgres id')!)).toBe('ssh user → root (no password) → postgres (no password) → command');
    expect(sshHostPattern(withPw)).toBe(`ssh-su technik@db1 --su root --su-password ${id} --su postgres *`);
    expect(m(sshHostPattern(withPw)!, withPw)).toBe(true);
    expect(m(chain, chain)).toBe(true);
    const no: [string, string][] = [
      ['ssh-su technik@db1 --su root *', chain],
      ['ssh-su technik@db1 --su postgres *', chain],
      ['ssh-su technik@db1 --su root --su postgres *', 'ssh-su technik@db1 --su root id'],
      ['ssh-su technik@db1 --su root --su postgres *', 'ssh-su technik@db1 --su postgres id'],
      ['ssh-su technik@db1 --su postgres --su root *', chain],
      ['ssh-su technik@db1 --su root --su mysql *', chain],
      ['ssh-su technik@db1 --su root --su postgres *', 'ssh-su technik@db1 --su root --su postgres --su admin id'],
      ['ssh-su technik@db1 --su root --su postgres *', withPw],
      [`ssh-su technik@db1 --su root --su postgres --su-password ${id} *`, withPw],
      ['ssh-su technik@db1 --su root --su-password 0b0e7c64-0000-4000-8000-000000000002 --su postgres *', withPw],
      ['ssh-su technik@db1 --su * psql *', chain],
    ];
    for (const [pattern, command] of no) expect(m(pattern, command), `${pattern} | ${command}`).toBe(false);
    expect(m('ssh-su technik@db1 --su root --su postgres *', chain)).toBe(true);
    expect(m('ssh-su technik@db1 --su root --su * psql *', chain)).toBe(true);
    const five = sshSuInfo('ssh-su h --su a --su b --su c --su d --su e id')!;
    expect(five.chain.length).toBe(SU_CHAIN_MAX);
    expect(five.command).toBe('--su e id');
  });
});

describe('ssh routes', () => {
  it('shows the jump hosts without the daemon decorations', () => {
    expect(sshRoute('ssh -i SHA256:abc -J bastion~i=SHA256:abc,ops@inner:2200~pw=0b0e7c64-0000-4000-8000-000000000001 web1 uptime')).toEqual({
      hops: ['bastion', 'ops@inner:2200'],
      dest: 'web1',
    });
    expect(sshRoute('scp-up -J bastion db1:/tmp/y ./y')).toEqual({ hops: ['bastion'], dest: 'db1' });
    expect(sshRoute('ssh web1 uptime')).toBeUndefined();
    expect(sshRoute('ls -J x')).toBeUndefined();
    expect(sshRoute(null)).toBeUndefined();
  });
  it('binds a pattern to the same route', () => {
    expect(commandPatternMatch('ssh -J bastion web1 *', 'ssh -J bastion web1 uptime')).toBe(true);
    expect(commandPatternMatch('ssh -J bastion web1 *', 'ssh web1 uptime')).toBe(false);
    expect(commandPatternMatch('ssh -J bastion web1 *', 'ssh -J other web1 uptime')).toBe(false);
  });
  it('matches a route hop by hop: a glob crosses neither a hop nor a decoration', () => {
    const m = commandPatternMatch;
    expect(m('ssh -J bastion* web1 *', 'ssh -J bastion2 web1 id')).toBe(true);
    expect(m('ssh -J bastion* web1 *', 'ssh -J bastion,evil web1 id')).toBe(false);
    expect(m('ssh -J bastion web1 *', 'ssh -J bastion~i=SHA256:abc,evil web1 id')).toBe(false);
    expect(m('ssh -J bastion* web1 *', 'ssh -J bastion~i=SHA256:abc web1 id')).toBe(false);
    expect(m('ssh -J bastion~i=* web1 *', 'ssh -J bastion~i=SHA256:abc web1 id')).toBe(false);
    expect(m('ssh -J bastion~i=SHA256:abc web1 *', 'ssh -J bastion~i=SHA256:other web1 id')).toBe(false);
    expect(m('ssh -J bastion*~i=SHA256:abc,ops@inner:2200 web1 *', 'ssh -J bastion2~i=SHA256:abc,ops@inner:2200 web1 id')).toBe(true);
    expect(m('ssh -J b1,b2 web1 *', 'ssh -J b1 web1 id')).toBe(false);
  });
  it('recognizes the host key discovery string', () => {
    const d = 'ssh -J bastion web1 # sesa: learn the host key only, nothing is run on the host';
    expect(isDiscoveryCommand(d)).toBe(true);
    expect(isDiscoveryCommand('ssh -J bastion web1 uptime')).toBe(false);
    expect(isDiscoveryCommand(null)).toBe(false);
  });
});

describe('remote shell marker (R1)', () => {
  it('is kept by the host pattern and binds both ways', () => {
    expect(sshHostPattern('ssh --shell cmd web1 dir')).toBe('ssh --shell cmd web1 *');
    expect(commandPatternMatch('ssh --shell cmd web1 *', 'ssh --shell cmd web1 dir')).toBe(true);
    expect(commandPatternMatch('ssh web1 *', 'ssh --shell cmd web1 dir')).toBe(false);
    expect(commandPatternMatch('ssh --shell cmd web1 *', 'ssh --shell powershell web1 dir')).toBe(false);
    expect(commandPatternMatch('ssh --shell cmd web1 *', 'ssh web1 dir')).toBe(false);
    expect(commandPatternMatch('ssh *', 'ssh --shell cmd web1 dir')).toBe(true);
  });
});

describe('agent forwarding marker (F1)', () => {
  it('is kept by the host pattern and binds both ways', () => {
    const fwd = 'ssh -A -i SHA256:A web1 git pull';
    const plain = 'ssh -i SHA256:A web1 git pull';
    expect(sshHostPattern(fwd)).toBe('ssh -A -i SHA256:A web1 *');
    expect(commandPatternMatch(sshHostPattern(fwd)!, fwd)).toBe(true);
    expect(commandPatternMatch(sshHostPattern(fwd)!, plain)).toBe(false);
    expect(commandPatternMatch(sshHostPattern(plain)!, fwd)).toBe(false);
    expect(commandPatternMatch('ssh *', plain)).toBe(true);
    expect(commandPatternMatch('ssh *', fwd)).toBe(false);
    expect(sshForwardsAgent(fwd)).toBe(true);
    expect(sshForwardsAgent(plain)).toBe(false);
    expect(sshForwardsAgent('ssh web1 -A id')).toBe(false);
    expect(sshForwardsAgent('ssh-su -A web1 --su root id')).toBe(true);
  });
});

describe('device sessions (ADR 0045)', () => {
  const id = '0b0e7c64-0000-4000-8000-000000000001';
  const h = 'a'.repeat(64);
  const c = `ssh-session -i SHA256:A -p 2222 ops@sw1 --profile cisco-ios --enable-password ${id} -- show version ; show clock`;
  const t = `ssh-session sw1 --template ${h} -- show version`;
  const m = commandPatternMatch;

  it('takes a session string apart (mirrored vectors of ssh_session_info)', () => {
    expect(isSshCommandString(c)).toBe(true);
    expect(sshSessionInfo(c)).toEqual({
      sshUser: 'ops',
      host: 'sw1',
      profile: 'cisco-ios',
      template: null,
      enablePassword: true,
      commands: ['show version', 'show clock'],
    });
    expect(sshSessionInfo(t)).toMatchObject({ profile: null, template: h, enablePassword: false, commands: ['show version'] });
    expect(sshSessionInfo('ssh sw1 show version')).toBeUndefined();
    expect(sshSessionInfo('ssh-session sw1 show version')).toBeUndefined();
    expect(sshSessionInfo('ssh-session sw1 --profile cisco-ios show version')).toBeUndefined();
    expect(sshSuInfo(c)).toBeUndefined();
  });

  it('binds profile, template hash and enable password item (mirrored vectors of command_pattern_match)', () => {
    expect(m(c, c)).toBe(true);
    const pat = sshHostPattern(c);
    expect(pat).toBe(`ssh-session -i SHA256:A -p 2222 ops@sw1 --profile cisco-ios --enable-password ${id} -- *`);
    const withHead = (head: string, tail: string) => `ssh-session -i SHA256:A -p 2222 ${head} -- ${tail}`;
    expect(m(pat!, withHead(`ops@sw1 --profile cisco-ios --enable-password ${id}`, 'show clock'))).toBe(true);
    for (const other of [
      `ops@sw10 --profile cisco-ios --enable-password ${id}`,
      `root@sw1 --profile cisco-ios --enable-password ${id}`,
      `sw1 --profile cisco-ios --enable-password ${id}`,
      `ops@sw1 --profile cisco-asa --enable-password ${id}`,
      `ops@sw1 --template ${h} --enable-password ${id}`,
      'ops@sw1 --profile cisco-ios',
      'ops@sw1 --profile cisco-ios --enable-password 0b0e7c64-0000-4000-8000-000000000002',
    ]) {
      expect(m(pat!, withHead(other, 'show clock')), other).toBe(false);
    }
    const tp = sshHostPattern(t);
    expect(tp).toBe(`ssh-session sw1 --template ${h} -- *`);
    expect(m(tp!, `ssh-session sw1 --template ${h} -- show clock`)).toBe(true);
    expect(m(tp!, `ssh-session sw1 --template ${'b'.repeat(64)} -- show clock`)).toBe(false);
    expect(m('ssh-session sw1 --template * -- *', t)).toBe(false);
    expect(m('ssh-session sw1 --profile cisco-* -- show *', 'ssh-session sw1 --profile cisco-ios -- show clock')).toBe(true);
    for (const p of ['ssh-session *', 'ssh *', 'ssh-su *', 'ssh sw1 *', 'ssh-session sw1 *', '*']) {
      expect(m(p, c), p).toBe(false);
      expect(m(p, t), p).toBe(false);
    }
    expect(m(pat!, 'ssh -i SHA256:A -p 2222 ops@sw1 show clock')).toBe(false);
    expect(sshForwardsAgent('ssh-session -A sw1 --profile cisco-ios -- x')).toBe(false);
    expect(sshHostPattern('ssh-session sw1 --profile cisco-ios --')).toBeUndefined();
    expect(sshHostPattern('ssh-session sw1 -- show clock')).toBeUndefined();
    expect(sshHostPattern('ssh-session sw* --profile cisco-ios -- show clock')).toBeUndefined();
  });

  it('offers exact and this host, never a first-word or "any command" pattern', () => {
    expect(patternSuggestions(c)).toEqual({ exact: c, host: sshHostPattern(c) });
    expect(patternSuggestions('ssh-session sw1 --profile cisco-ios -- show x*')).toEqual({ host: 'ssh-session sw1 --profile cisco-ios -- *' });
  });

  it('shows profile, template lines and the command list of the mock approvals', () => {
    for (const kind of ['sshsession', 'sshsessiontemplate'] as const) {
      const p = mockPending(kind);
      if (p.kind.type !== 'capture_command') throw new Error('kind');
      const info = sshSessionInfo(p.kind.command);
      expect(info?.host).toBe('core-sw-01.example.invalid');
      expect(info?.sshUser).toBe('technik');
      expect(info?.enablePassword).toBe(true);
      expect(info?.commands).toEqual(['show version', 'show running-config | include ^hostname', 'show interfaces status', 'show vlan brief']);
      const lines = sessionTemplateLines(p.kind.context);
      if (kind === 'sshsession') {
        expect(info?.profile).toBe('cisco-ios');
        expect(lines).toEqual([]);
        expect(p.findings ?? []).toEqual([]);
      } else {
        expect(info?.template).toMatch(/^[0-9a-f]{64}$/);
        expect(p.kind.context).toContain(info!.template!);
        expect(lines).toHaveLength(6);
        expect(lines[0]).toBe('prompt pattern: ^core-sw-01>\\s*$');
        expect(lines).toContain('enable command: enable');
        expect((p.findings ?? []).map((f) => f.code)).toEqual(['session_template', 'session_template_enable']);
      }
    }
    expect(sessionTemplateLines(null)).toEqual([]);
    expect(sessionTemplateLines('key: x | password: template: y')).toEqual([]);
  });
});

describe('passkey approval strings (ADR 0046)', () => {
  const get = 'passkey-get example.org https://sso.example.org';
  it('offers this command and this relying party, never a first-word pattern', () => {
    expect(isPasskeyCommand(get)).toBe(true);
    expect(patternSuggestions(get)).toEqual({ exact: get, host: 'passkey-get example.org *' });
    expect(commandPatternMatch('passkey-get example.org *', get)).toBe(true);
    expect(patternSuggestions('passkey-create example.org https://sso.example.org demo')).toEqual({
      exact: 'passkey-create example.org https://sso.example.org demo',
    });
    expect(isPasskeyCommand('passkey-tool get')).toBe(false);
  });
  it('has mock requests for both operations', () => {
    const g = mockPending('passkey').kind;
    expect(g.type === 'access' && g.passkey?.operation).toBe('get');
    const c = mockPending('passkeycreate').kind;
    expect(c.type === 'capture_command' && c.passkey?.operation).toBe('create');
  });
});
