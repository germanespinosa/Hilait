"""Loopback-only SSH/SFTP server for integration tests. No system shell is executed."""
import asyncio
import pathlib
import sys
import shlex
import asyncssh

root = pathlib.Path(sys.argv[1]).resolve()
# Optional second argument: an authorized_keys file enabling public-key login for harbor-test.
authorized = sys.argv[2] if len(sys.argv) > 2 else None
root.mkdir(parents=True, exist_ok=True)

class Server(asyncssh.SSHServer):
    def begin_auth(self, username):
        return True
    def password_auth_supported(self):
        return True
    def public_key_auth_supported(self):
        return authorized is not None
    def validate_password(self, username, password):
        return username == 'harbor-test' and password == 'loopback-fixture-only'

async def shell(process):
    if process.command:
        # Emulate sudo's isolated stdin contract; never execute a system command.
        args = shlex.split(process.command)
        if args[:5] == ['/usr/bin/sudo', '-k', '-n', '/bin/sh', '-lc'] and len(args) == 6:
            mark, _, command = args[5].partition('\n')
            if 'passwordless' not in command:
                process.stderr.write('sudo: a password is required\n')
                process.exit(1)
                return
            # A NOPASSWD rule: sudo reads nothing, so the command gets whatever Hilait sent.
            received = await process.stdin.read()
            process.stdout.write(mark.removeprefix('printf %s ') + 'input: ' + repr(received) + '\n')
            process.exit(0)
            return
        if args[:7] != ['/usr/bin/sudo', '-k', '-S', '-p', '', '/bin/sh', '-lc'] or len(args) != 8:
            process.stderr.write('Invalid managed sudo invocation\n')
            process.exit(2)
            return
        supplied = await process.stdin.readline()
        if supplied != 'fixture-sudo-secret\n':
            process.stderr.write('sudo: authentication failed\n')
            process.exit(1)
            return
        if 'wait-for-cancel' in args[7]:
            process.stdout.write('fixture awaiting cancellation\n')
            await asyncio.sleep(60)
            process.exit(0)
            return
        process.stdout.write('managed sudo succeeded\n')
        process.exit(0)
        return
    process.stdout.write('Harbor fixture — 日本語 café 😀\r\n')
    while True:
        try:
            line = await process.stdin.readline()
            if not line or line.strip() == 'exit':
                process.exit(0)
                return
            if line.strip().startswith('sudo '):
                # Emulate an interactive sudo password prompt (input is not echoed, like the real one).
                process.stdout.write('[sudo] password for harbor-test: ')
                process.channel.set_echo(False)
                supplied = await process.stdin.readline()
                process.channel.set_echo(True)
                process.stdout.write('\r\n' + ('sudo accepted\r\n' if supplied.strip() == 'fixture-sudo-secret'
                                                else 'Sorry, try again.\r\n'))
                continue
            process.stdout.write('echo: ' + line)
        except asyncssh.TerminalSizeChanged:
            pass

async def main():
    server = await asyncssh.create_server(Server, '127.0.0.1', 0,
        server_host_keys=[asyncssh.generate_private_key('ssh-ed25519')],
        process_factory=shell,
        **({"authorized_client_keys": authorized} if authorized else {}),
        sftp_factory=lambda channel: asyncssh.SFTPServer(channel, chroot=str(root)))
    print(server.get_port(), flush=True)
    await asyncio.Future()

asyncio.run(main())
