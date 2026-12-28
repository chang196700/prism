"""Reproduce the small, offline protocol and file fixtures used in tests and examples."""
from pathlib import Path
from struct import pack
from zlib import compress, crc32

HERE = Path(__file__).resolve().parent.parent / 'samples'
HERE.mkdir(exist_ok=True)

def write(name, data):
    (HERE / name).write_bytes(data)

def chunk(kind, body):
    return pack('>I',len(body)) + kind + body + pack('>I',crc32(kind + body))

def checksum(data):
    acc = sum(int.from_bytes((data+b'\0')[i:i+2], 'big') for i in range(0,len(data),2))
    while acc >> 16:
        acc = (acc >> 16) + (acc & 0xffff)
    return pack('>H', 0xffff ^ acc)

def rtu(data):
    crc = 0xffff
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0xa001 if crc & 1 else 0)
    return data + pack('<H',crc)

def mach_object(cpu, subtype):
    """Little-endian MH_OBJECT with a data section and a named symbol."""
    payload = b"Prism!\0\0"
    names = b"\0_value\0"
    header = pack("<8I", 0xfeedfacf, cpu, subtype, 1, 4, 232, 0, 0)
    data_at = len(header) + 232
    segment = pack("<II16sQQQQIIII", 0x19, 152, b"", 0, len(payload),
                   data_at, len(payload), 3, 3, 1, 0)
    section = pack("<16s16sQQ8I", b"__const", b"__DATA", 0, len(payload),
                   data_at, 3, 0, 0, 0, 0, 0, 0)
    build = pack("<8I", 0x32, 32, 1, 0x000d0000, 0x000e0000, 1, 1, 0x000f0000)
    uuid = pack("<II16s", 0x1b, 24, bytes(range(16)))
    symbol = pack("<IBBHQ", 1, 0x0f, 1, 0, 0)
    symoff = data_at + len(payload)
    table = pack("<6I", 2, 24, symoff, 1, symoff + len(symbol), len(names))
    body = header + segment + section + build + uuid + table
    assert len(body) == data_at
    return body + payload + symbol + names

def mach_samples():
    arm = mach_object(0x0100000c, 0)
    x86 = mach_object(0x01000007, 3)
    write("arm64.macho", arm)
    second = (64 + len(x86) + 63) & ~63
    entries = (pack(">II", 0xcafebabe, 2)
               + pack(">5I", 0x01000007, 3, 64, len(x86), 6)
               + pack(">5I", 0x0100000c, 0, second, len(arm), 6))
    write("universal.macho", (entries.ljust(64, b"\0") + x86).ljust(second, b"\0") + arm)

def image_samples():
    # Synthetic PE data image. One .data section, no entry point or code.
    for wide in (False, True):
        width = 8 if wide else 4
        opt_size = 240 if wide else 224
        base = b'MZ'.ljust(60, b'\0') + pack('<I', 128)
        head = b'PE\0\0' + pack('<HHIIIHH', 0x8664 if wide else 0x14c, 1, 0, 0, 0,
                                 opt_size, 0x2022 if wide else 0x2102)
        opt = bytearray(opt_size)
        opt[0:2] = pack('<H', 0x20b if wide else 0x10b)
        opt[8:12] = pack('<I', 512)
        opt[32-width:32] = (0x180000000 if wide else 0x400000).to_bytes(width, 'little')
        opt[32:40] = pack('<II', 4096, 512)
        opt[56:64] = pack('<II', 8192, 512)
        opt[68:70] = pack('<H', 3)
        opt[opt_size-132:opt_size-128] = pack('<I', 16)
        sec = pack('<8s6I2HI', b'.data', 6, 4096, 512, 512, 0, 0, 0, 0, 0xc0000040)
        result = (base.ljust(128, b'\0') + head + opt + sec).ljust(512, b'\0')
        write('header64.pe' if wide else 'header32.pe', result + b'Prism\n'.ljust(512, b'\0'))
    # A minimal module exporting an empty function and a custom section.
    write('module.wasm', b'\0asm\1\0\0\0' + bytes.fromhex('010401600000 03020100')
          + b'\x07\x08\x01\x04demo\0\0' + bytes.fromhex('0a040102000b')
          + b'\0\x06\x04note!')


def archive_samples():
    msg, name = b'Prism\n', b'readme.txt'
    # Stored ZIP member with Unix epoch-independent timestamps and metadata.
    common = pack('<5H3I2H', 20, 0, 0, 0, 33, crc32(msg), len(msg), len(msg), len(name), 0)
    local = b'PK\3\4' + common + name + msg
    central = b'PK\1\2\24\0' + common + bytes(14) + name
    end = b'PK\5\6' + pack('<4H2IH', 0, 0, 1, 1, len(central), len(local), 0)
    write('demo.zip', local + central + end)
    # Use a literal uncompressed DEFLATE block for reproducibility across zlib versions.
    stream = b'\x01' + pack('<HH', len(msg), len(msg) ^ 0xffff) + msg
    write('hello.gz', bytes.fromhex('1f8b08080000000000ff') + name + b'\0' + stream
          + pack('<II', crc32(msg), len(msg)))
    header = bytearray(512)
    header[:len(name)] = name
    header[100:124] = b'0000644\0' + b'0000000\0' * 2
    header[124:148] = b'00000000006\0' + b'00000000000\0'
    header[148:157] = b'        0'
    header[257:265] = b'ustar\00000'
    header[148:156] = f'{sum(header):06o}\0 '.encode()
    write('demo.tar', header + msg.ljust(512, b'\0') + bytes(1024))


def media_samples():
    def segment(tag, payload):
        return bytes([255, tag]) + pack('>H', 2 + len(payload)) + payload

    huffman = b'\1' + bytes(16)
    jpeg = (b'\xff\xd8' + segment(0xe0, b'JFIF\0\1\1\0\0\1\0\1\0\0')
            + segment(0xdb, b'\0' + b'\1' * 64)
            + segment(0xc0, bytes.fromhex('08 0001 0001 01 01 11 00'))
            + segment(0xc4, b'\0' + huffman + b'\x10' + huffman)
            + segment(0xda, bytes.fromhex('01 01 00 00 3f 00')) + b'\x3f\xff\xd9')
    write('pixel.jpg', jpeg)
    write('pixel.bmp', b'BM' + pack('<III', 58, 0, 54)
          + pack('<IiiHH6I', 40, 1, 1, 1, 24, 0, 4, 0, 0, 0, 0) + b'\x4e\xab\x7a\0')
    write('pixel.gif', b'GIF89a' + bytes.fromhex(
        '0100 0100 800000 7aab4e ffffff 21f9040000000000 2c000000000100010000 02024401003b'))

    def riff(kind, chunks):
        body = kind + b''.join(name + pack('<I', len(data)) + data + bytes(len(data) % 2)
                               for name, data in chunks)
        return b'RIFF' + pack('<I', len(body)) + body

    write('tone.wav', riff(b'WAVE', [(b'fmt ', pack('<HHIIHH', 1, 1, 8000, 16000, 2, 16)),
                                     (b'data', pack('<4h', 0, 1024, 0, -1024))]))
    # VP8L, single green pixel. Simple one-symbol prefix codes, LSB first.
    bits = [0, 0, 0]
    for value in (171, 122, 78, 255, 0):
        bits.extend([1, 0, 1])
        bits.extend((value >> bit) & 1 for bit in range(8))
    encoded = sum(b << i for i, b in enumerate(bits)).to_bytes((len(bits) + 7) // 8, 'little')
    write('pixel.webp', riff(b'WEBP', [(b'VP8L', b'\x2f' + bytes(4) + encoded)]))


def packet_samples():
    addresses = bytes.fromhex('c0000201 c6336402')
    ip6 = bytes.fromhex('20010db8000000000000000000000001 20010db8000000000000000000000002')
    macs = bytes.fromhex('020000000001 020000000002')
    question = b'\x07example\x03org\0' + pack('>HH', 1, 1)
    answer = pack('>HHHIH', 0xc00c, 1, 1, 300, 4)
    dns = pack('>6H', 0xabcd, 0x8180, 1, 1, 0, 0) + question + answer + b'\xc0\x00\x02\x05'
    write('answer.dns', dns)
    arp = pack('>HHBBH', 1, 0x0800, 6, 4, 1) + macs[6:] + addresses[:4] + bytes(6) + addresses[4:]
    write('request.arp', arp)
    icmp = bytes.fromhex('0800000000010002') + b'demo'
    write('echo.icmp', icmp[:2] + checksum(icmp) + icmp[4:])
    icmp6 = b'\x80' + icmp[1:]
    write('echo.icmp6', icmp6[:2] + checksum(ip6 + pack('>II', len(icmp6), 58) + icmp6) + icmp6[4:])
    udp = pack('>4H', 53, 12345, 8 + len(dns), 0) + dns
    udp4 = udp[:6] + checksum(addresses + pack('>HH', 17, len(udp)) + udp) + dns
    udp6 = udp[:6] + checksum(ip6 + pack('>II', len(udp), 17) + udp) + dns
    write('segment.udp', udp4)
    ipv6 = pack('>IHBB', 0x60012345, 8 + len(udp6), 0, 64) + ip6 + bytes([17, 0, 1, 4, 0, 0, 0, 0])
    write('ipv6-udp.bin', ipv6 + udp6)
    ip = pack('>BBHHHBBH', 0x45, 0, 20 + len(udp4), 42, 0x4000, 64, 17, 0) + addresses
    frame = macs + bytes.fromhex('8100 0007 0800') + ip[:10] + checksum(ip) + ip[12:] + udp4
    write('vlan-dns.eth', frame)
    write('dns.pcap', pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
          + pack('<IIII', 10, 42, len(frame), len(frame)) + frame)

    def block(kind, body):
        body += bytes(-len(body) % 4)
        total = 12 + len(body)
        return pack('<II', kind, total) + body + pack('<I', total)

    write('dns.pcapng', block(0x0a0d0d0a, pack('<IHHq', 0x1a2b3c4d, 1, 0, -1))
          + block(1, pack('<HHI', 1, 0, 65535))
          + block(6, pack('<5I', 0, 0, 10000042, len(frame), len(frame)) + frame))
    write('request.mbap', bytes.fromhex('0012 0000 0006 01 03 0000 000a'))


def firmware_samples():
    data = b'Prism\0\0\0'
    uf2 = pack('<8I', 0x0a324655, 0x9e5d5157, 0, 0x08000000, len(data), 0, 1, 0)
    write('firmware.uf2', uf2 + data.ljust(476, b'\0') + pack('<I', 0x0ab16f30))
    head = pack('>7I4B32s', 0x27051956, 0, 0, len(data), 0x8000, 0x8000, crc32(data),
                5, 2, 2, 0, b'Prism sample')
    write('firmware.uimg', head[:4] + pack('>I', crc32(head)) + head[8:] + data)
    strings = b'compatible\0status\0'
    tree = (pack('>II', 1, 0) + pack('>3I', 3, 11, 0) + b'prism,demo\0\0'
            + pack('>I', 1) + b'uart\0\0\0\0' + pack('>3I', 3, 5, 11) + b'okay\0\0\0\0'
            + pack('>3I', 2, 2, 9))
    header = pack('>10I', 0xd00dfeed, 56 + len(tree) + len(strings), 56, 56 + len(tree), 40,
                  17, 16, 0, len(strings), len(tree))
    write('device.dtb', header + bytes(16) + tree + strings)


def main():
    image_samples()
    archive_samples()
    media_samples()
    packet_samples()
    firmware_samples()
    mach_samples()
    write('request.rtu',rtu(bytes.fromhex('01 03 00 00 00 0a')))
    write('response.rtu',rtu(bytes.fromhex('01 03 04 00 0a 01 2b')))
    write('exception.rtu',rtu(bytes.fromhex('01 83 02')))
    write('frame.bin',bytes.fromhex('a2 41 42 ff'))
    write('log.json',br'{"time":123456789012345678901234567890,"tags":["alpha","\u706f"],"ok":true,"tag":"a","tag":"b"}')
    ihdr = pack('>IIBBBBB', 1, 1, 8, 2, 0, 0, 0)
    encoded = compress(bytes.fromhex('00 7a ab 4e'))
    write('split.png', b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR',ihdr) + chunk(b'tEXt',b'Title\0A')
          + chunk(b'IDAT',encoded[:5]) + chunk(b'IDAT',encoded[5:]) + chunk(b'IEND',b''))
    ips=bytes.fromhex('c0000201 c6336402')
    segment=pack('>HHIIHHHH',12345,443,100,0,0x5002,8192,0,0)+b'xyz'
    seglen=len(segment)
    tcp=segment[:16]+checksum(ips+pack('>HH',6,seglen)+segment)+segment[18:]
    ip=pack('>BBHHHBBH',0x45,0,20+seglen,123,0x4000,64,6,0)+ips
    write('ipv4-tcp.bin', ip[:10]+checksum(ip)+ip[12:]+tcp)
    write('segment.tcp',tcp)
    for bits in [32,64]:
        for order in ['le','be']:
            wide=bits==64
            sig=b'\x7fELF'+bytes([2 if wide else 1,1 if order=='le' else 2,1])+bytes(9)
            fmt=('<' if order=='le' else '>')+'HHI'+('QQQ' if wide else 'III')+'IHHHHHH'
            write(f'header{bits}{order}.elf',sig+pack(fmt,2,62 if wide else 3,1,0x401000,0,0,0,64 if wide else 52,0,0,0,0,0))

if __name__ == '__main__':
    main()
