"""Unix PTY smoke test for Prism's interactive terminal and cleanup."""
import fcntl
import json
import os
from pathlib import Path
import pty
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time

base = Path(__file__).resolve().parent.parent
prism = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else base / 'target/debug/prism'

def drain(fd, timeout=.15):
    data = bytearray()
    end = time.monotonic() + timeout
    while time.monotonic() < end and select.select([fd], [], [], max(0,end-time.monotonic()))[0]:
        chunk=os.read(fd,65536)
        # Answer the standard terminal cursor-position request from crossterm.
        if b'\x1b[6n' in chunk:
            os.write(fd,b'\x1b[1;1R')
        data.extend(chunk)
    return data

def check(name, commands, code, args=()):
    master, slave = pty.openpty()
    original = termios.tcgetattr(slave)
    fcntl.ioctl(slave, termios.TIOCSWINSZ,struct.pack('HHHH',30,122,0,0))
    proc = subprocess.Popen([prism,'tui',base/'samples'/name,*args],stdin=slave,stdout=slave,stderr=slave,
                            env=dict(os.environ, TERM='xterm-256color'))
    data = bytearray()
    try:
        deadline=time.monotonic()+10
        explicit = any(opt in args for opt in ('--format', '-f', '--schema'))
        marker = b'Hex' if explicit else b'Choose format'
        while marker not in data and time.monotonic()<deadline and proc.poll() is None:
            data.extend(drain(master))
        assert marker in data and b'PRISM' in data, repr(data[-400:])
        if explicit:
            assert b'Choose format' not in data
        else:
            assert b'Hex' not in data and b'Fields' not in data
            for option in [b'elf', b'png', b'json', b'mach-o', b'ipv4', b'tcp', b'modbus-rtu', b'pe ', b'wasm', b'webp']:
                assert option in data, (option, repr(data[-500:]))
        for cmd in commands:
            if isinstance(cmd,bytes):
                deadline=time.monotonic()+8
                while cmd not in data and time.monotonic()<deadline and proc.poll() is None:
                    data.extend(drain(master))
                assert cmd in data, (cmd,repr(data[-500:]))
                continue
            os.write(master,cmd.encode())
            data.extend(drain(master,.2))
        deadline=time.monotonic()+5
        while proc.poll() is None and time.monotonic()<deadline:
            data.extend(drain(master,.1))
        if proc.poll() is None:
            print(repr(data[-550:]))
        proc.wait(timeout=1)
        data.extend(drain(master))
        assert proc.returncode==code, (proc.returncode,repr(data[-500:]))
        assert b'\x1b[?1049h' in data and b'\x1b[?1049l' in data, 'alternate screen not restored'
        assert termios.tcgetattr(slave)==original, 'terminal settings not restored'
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        os.close(master)
        os.close(slave)
    print(f'PASS {name}  {len(data)} terminal bytes, state restored')

with tempfile.TemporaryDirectory() as tmp:
    out = Path(tmp) / 'report.json'
    check('split.png',[b'Detected', b'Other formats', '\r', b'Hex', '/idat\r','x','g16\r','?','?',f'e{out}\r','q'],0)
    saved=json.loads(out.read_text())
    assert len(next(n for n in saved['fields'] if n['path']=='idat')['spans'])==2
    check('request.rtu',[b'No matching signature', 'modbus\r', b'quantity', 'p',b'Diagnostics','p','v','v','i','\x03'],0)
    check('frame.bin',['\x1b', b'Hex','s'+str(base/'samples/frame.prism')+'\r',b'payload','q'],0)
    check('ipv4-tcp.bin',['/version\r','\r','q'],0,['--schema','@ksy/ipv4'])
    check('frame.bin',['g0:5\r','p',b'length_ok','p','q'],0,
          ['--schema',base/'samples/frame.ksy','--rules',base/'samples/frame.rules'])
    check('universal.macho',[b'Detected', '1\r', b'fat_header', '/slices[1].header.architecture\r', 'q'],0)
    check('arm64.macho',['f',b'Choose format','mach\r', b'cputype', 'q'],0,['-f','macho'])
    check('ipv4-tcp.bin',[b'No matching signature','@ksy/ipv4\r',b'total_length','q'],0)
    check('log.json',[b'No matching signature','json\r',b'tag','q'],0)
    check('header64.pe',[b'Detected', '\x1b[F', b'@ksy/ipv4', b'uimage', '\x1b[H', '\r', b'machine', 'q'],0)
    check('dns.pcapng',[b'Detected', 'pcapng\r', b'blocks', '/answers[0].name\r', 'q'],0)
    check('segment.udp',[b'No matching signature', 'udp\r', b'src_port', 'q'],0)
    check('pixel.webp',[b'Detected', 'webp\r', b'chunks', 'q'],0)
    check('request.rtu',['q'],0)
