"""Generate deterministic branch witnesses, not general conformance examples.

Run from the checkout via uv run --with pyyaml python tools/ksy_vectors.py.
Only the ICC tag registry is read from the pinned specification. All payload
layouts, expected offsets and field values below are independently constructed.
"""
import json
from pathlib import Path
from struct import pack
import zlib
import yaml
from samples import checksum,chunk

BASE=Path(__file__).resolve().parent.parent
DST=BASE/'fixtures'/'ksy'
DST.mkdir(exist_ok=True,parents=True)
cases=[]
PNG='image/png'
IP='network/ipv4_packet'
TCP='network/tcp_segment'
ELF='executable/elf'

def case(schema,name,buf,expected):
    (DST/name).write_bytes(buf)
    cases.append(dict(schema=schema,file=name,checks=expected))

def u2(n):
    return pack('>H',n)

def u4(n):
    return pack('>I',n)

def ipv4(protocol,payload,options=b''):
    head=pack('>BBHHHBBH',0x45+len(options)//4,0,20+len(options)+len(payload),123,0,30,protocol,0)
    head+=bytes.fromhex('c0000201 c6336402')+options
    return head[:10]+checksum(head)+head[12:]+payload

def network():
    udp=pack('>HHHH',4321,53,10,0)+b'UD'
    tcp=bytearray((BASE/'samples/segment.tcp').read_bytes())
    case(TCP,'tcp-base.bin',tcp,{'dst_port':[443,2,2],'flags.syn':[True,13,1]})
    tcp[12]=0x60
    tcp[20:20]=bytes.fromhex('020405b4')
    tcp[16:18]=b'\0\0'
    tcp[16:18]=checksum(bytes.fromhex('c0000201 c6336402 0006')+u2(len(tcp))+tcp)
    case(TCP,'tcp-options.bin',tcp,{'options':[None,20,4],'data_offset':[6,12,1]})
    case(IP,'ip-tcp.bin',ipv4(6,tcp,b'\x83\x04ab'),{
        'options.entries[0].number':[3],'body.body.src_port':[12345,24,2],
        'options.entries[0].copy':[1],'body.body.body':[None,48,3]})
    case(IP,'ip-udp.bin',ipv4(17,udp,b'\x01\x02\x02\x02'),{'body.body.dst_port':[53,26,2]})
    for msg in [3,11,8,0,5]:
        data=bytes([msg,0,0,0])+u2(0x9999)+u2(2)+b'xyz'
        data=data[:2]+checksum(data)+data[4:]
        case(IP,f'ip-icmp-{msg}.bin',ipv4(1,data),{'body.body.icmp_type':[msg,20,1]})
    case(IP,'ip-nested.bin',ipv4(4,ipv4(17,udp)),{'body.body.body.body.src_port':[4321,40,2]})
    for ext in [0,3]:
        hop=bytes([59,ext])+bytes(max(1,ext-1))
        v6=bytes.fromhex('6abd1234')+u2(len(hop))+bytes([0,16])+bytes(32)+hop
        case(IP,f'ip-v6-{ext}.bin',ipv4(41,v6),{
            'body.body.flow_label':[0xd1234,21,3],'body.body.next_header.body.next_header_type':[59,60,1]})
    case(IP,'ip-unknown.bin',ipv4(253,b'abc'),{'body.protocol':[253]})

def executable(bits,order):
    wide=bits==64
    e='<' if order=='le' else '>'
    def emit(fmt,*args):
        return pack(e+fmt,*args)
    n='Q' if wide else 'I'
    header=64 if wide else 52
    ph=56 if wide else 32
    sh=64 if wide else 40
    strings=b'\0demo\0lib.so\0alias\0'
    # Two linked entries and two linked auxiliary entries exercise independent relative bases.
    verdef=emit('HHHHIII',1,1,2,2,9,20,36)+emit('IIII',1,8,13,0)
    verdef+=emit('HHHHIII',1,2,3,1,10,20,0)+emit('II',1,0)
    verneed=emit('HHIII',1,2,6,16,48)+emit('IHHII',4,0,0x8002,1,16)+emit('IHHII',5,1,2,13,0)
    verneed+=emit('HHIII',1,1,6,16,0)+emit('IHHII',7,2,3,1,0)
    sym=emit('IBBHQQ',1,0x12,1,2,0x1000,32) if wide else emit('IIIBBH',1,0x1000,32,0x12,1,2)
    dyn=b''.join(emit(n+n,tag,val) for tag,val in [(1,6),(30,5),(0x6ffffffb,9),(0,0)])
    note=emit('III',3,5,1)+b'AB\0\0hello\0\0\0'
    rel=emit(n+n,0x1200,0x201)
    sections=[
        (0,b'',0,0),(3,strings,0,0),(2,bytes(len(sym))+sym,1,0),
        (11,sym,1,0),(6,dyn,1,0),(7,note,0,0),(9,rel,2,0),
        (4,rel+emit(n,19),2,0),(0x6fffffff,emit('HH',0x8002,0),3,0),
        (0x6ffffffd,verdef,1,2),(0x6ffffffe,verneed,1,2),
        (8,b'',0,0),(1,b'opaque',0,0),
        # Validly readable alternative links to a non-string section disable cross-table names.
        (0x6ffffffd,verdef,2,2),(0x6ffffffe,verneed,2,2),
        (6,dyn,2,0),(11,sym,2,0)]
    programs=[(3,b'/demo\0'),(2,dyn),(4,note),(1,b'data'),(0,b'')]
    shoff=header+ph*len(programs)
    base=shoff+len(sections)*sh
    ident=b'\x7fELF'+bytes([2 if wide else 1,1 if order=='le' else 2,1])+bytes(9)
    buf=ident+emit('HHI'+n*3+'IHHHHHH',2,62 if wide else 3,1,0x401000,header,shoff,0,header,ph,len(programs),sh,len(sections),1)
    bodies=b''
    for typ,data in programs:
        off=base+len(bodies)
        if wide:
            buf+=emit('IIQQQQQQ',typ,5,off,0,0,len(data),len(data),1)
        else:
            buf+=emit('IIIIIIII',typ,off,0,0,len(data),len(data),5,1)
        bodies+=data
    offsets=[]
    for typ,data,link,info in sections:
        off=base+len(bodies)
        offsets.append(off)
        buf+=emit('II'+n*4+'II'+n*2,1 if typ else 0,typ,3,0,off,len(data),link,info,1,0)
        bodies+=data
    assert len(buf)==base
    a='header.section_headers'
    case(ELF,f'full{bits}{order}.elf',buf+bodies,{
        'header.entry_point':[0x401000,24,bits//8],
        'header.program_headers[0].body.path_name':['/demo',base,6],
        f'{a}[2].body.entries[1].name':['demo',offsets[1]+1,5],
        f'{a}[4].body.entries[0].value_str':['lib.so',offsets[1]+6,7],
        f'{a}[5].body.entries[0].descriptor':[None,offsets[5]+16,5],
        f'{a}[7].body.entries[0].addend':[19,offsets[7]+2*(bits//8),bits//8],
        f'{a}[8].body.entries[0].is_hidden':[True],
        f'{a}[9].body.first_entry.first_aux.next.name':['alias',offsets[1]+13,6],
        f'{a}[9].body.first_entry.next.version_index':[3,offsets[9]+40,2],
        f'{a}[10].body.first_entry.next.first_aux.hash':[7,offsets[10]+64,4]})

def exif(e):
    def emit(fmt,*args):
        return pack(e+fmt,*args)
    # Exercise every EXIF scalar family, an unknown field type and indirect pointers.
    entries=[
        (256,1,2,b'AB'),(257,2,6,b'hello\0'),(258,3,2,emit('HH',101,202)),
        (259,4,1,emit('I',333)),(260,5,2,emit('IIII',3,2,1,0)),
        (261,6,1,b'\xff'),(262,7,1,b'D'),(263,8,1,emit('h',-4)),
        (264,9,1,emit('i',-20)),(265,10,2,emit('iiii',-3,2,1,0)),
        (266,11,1,emit('f',2.25)),(267,12,1,emit('d',1.5)),
        (268,129,6,'light\0'.encode()),(269,255,0,b''),
    ]
    base=8+2+(len(entries)+3)*12+4
    child=emit('H',1)+emit('HHII',1,4,1,19)+emit('I',0)
    entries.extend([(34853,4,1,emit('I',base)),(34665,13,1,emit('I',base)),(40965,9,1,emit('i',base))])
    buf=(b'II' if e=='<' else b'MM')+emit('HIH',42,8,len(entries))
    tail=child
    for tag,kind,count,value in entries:
        buf+=emit('HHI',tag,kind,count)
        if len(value)>4:
            buf+=emit('I',base+len(tail))
            tail+=value
        else:
            buf+=value.ljust(4,b'\0')
    buf+=emit('I',base)
    assert len(buf)==base
    return buf+tail

def png(color,extra):
    head=pack('>IIBBBBB',1,1,8,color,0,0,0)
    return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',head)+b''.join(chunk(k,b) for k,b in extra)+chunk(b'IDAT',zlib.compress(bytes(5)))+chunk(b'IEND',b'')

def images():
    for color,n in [(0,1),(2,3),(3,3),(4,2),(6,4)]:
        extra=[(b'sBIT',bytes([5])*n),(b'bKGD',bytes(1 if color==3 else 2 if color in [0,4] else 6))]
        if color in [0,2,3]:extra.append((b'tRNS',bytes(1 if color==3 else 6)))
        case(PNG,f'color-{color}.png',png(color,extra),{'ihdr.color_type':[color,25,1],'chunks[0].type':['sBIT']})
    z=zlib.compress(b'payload')
    extra=[
        (b'PLTE',bytes([123,4,5])),(b'cHRM',u4(12345)*8),(b'cICP',bytes(4)),
        (b'cLLI',u4(12)+u4(13)),(b'gAMA',u4(50000)),(b'mDCV',bytes(24)),
        (b'sRGB',bytes(1)),(b'hIST',u2(1)),(b'pHYs',u4(10)+u4(8)+b'\x01'),
        (b'pHYs',bytes(9)),(b'sPLT',b'A\0\x08'+bytes(6)),(b'sPLT',b'B\0\x10'+bytes(10)),
        (b'tIME',u2(2026)+bytes([1,2,3,4,5])),(b'iTXt',b'A\0\0\0en\0a\0plain'),
        (b'iTXt',b'B\0\1\0zh\0b\0'+z),(b'tEXt',b'T\0demo'),(b'zTXt',b'Z\0\0'+z),
        (b'acTL',u4(2)+u4(3)),(b'fcTL',pack('>IIIIIHHBB',0,1,1,0,0,1,0,0,0)),
        (b'fcTL',pack('>IIIIIHHBB',1,1,1,0,0,1,2,1,1)),(b'fdAT',u4(2)+b'a'),
        (b'mkBS',z),(b'mkTS',z),(b'prVW',z),(b'skMf',b'{}'),(b'skRf',bytes(16)+b'a'),
        (b'atCh',b'a\0\0b'),(b'atCh',b'b\0\1'+z)]
    case(PNG,'chunks.png',png(2,extra),{
        'chunks[0].body.entries[0].r':[123,41,1],
        'chunks[4].body.gamma':[0.5],'chunks[13].body.text':['plain'],
        'chunks[14].body.text':['payload'],'chunks[18].body.delay':[0.01],
        'chunks[19].body.delay':[0.5]})
    for e,order in [('<','le'),('>','be')]:
        p='chunks[0].body.exif.body.ifd0.fields'
        case(PNG,f'exif-{order}.png',png(2,[(b'eXIf',exif(e))]),{
            f'{p}[2].data.values[1]':[202,41+10+24+8+2,2],
            f'{p}[4].data.values[0].value':[1.5],f'{p}[5].data.values[0]':[-1],
            f'{p}[9].data.values[0].value':[-1.5],f'{p}[10].data.values[0]':[2.25],
            f'{p}[11].data.values[0]':[1.5],f'{p}[12].data.value':['light'],
            f'{p}[14].sub_ifd.fields[0].gps_tag':[1],
            f'{p}[16].sub_ifd.num_fields':[1]})


def icc_payload(ty,i):
    z=bytes(4)
    if ty=='parametric_curve_type':
        return z+u2(i)+bytes(2)+u4(123)*[1,3,4,5,7][i]
    if ty=='curve_type':
        return z+u4(i)+(bytes([9]) if i==1 else u2(7)*i)
    if ty=='lut_8_type':
        return z+bytes([1,1,2,0])+bytes(9*4)+u4(1)+u4(1)+bytes(515)
    if ty=='lut_16_type':
        return z+bytes([1,1,2,0])+bytes(9*4)+u2(1)+u2(1)+bytes(10)
    if ty in ['lut_a_to_b_type','lut_b_to_a_type']:
        return z+bytes(24)+b'tables'
    if ty=='multi_process_elements_type':
        return z+u2(1)+u2(1)+u4(1)+u4(24)+u4(3)+b'xyz'
    if ty=='named_color_2_type':
        return z+z+u4(1)+u4(i)+bytes(33*3)+bytes(6)+u2(17)*i
    mluc=z+u4(1)+u4(12)+b'enUS'+u4(4)+u4(28)+'棱镜'.encode('utf-16-be')
    if ty=='multi_localized_unicode_type':
        return mluc
    if ty=='profile_sequence_desc_type':
        return z+u4(1)+bytes(16)+b'sig '+z+b'tech'+(b'mluc'+z+z+u4(12))*2
    if ty=='profile_sequence_identifier_type':
        return z+u4(1)+u4(20)+u4(28)+bytes(16)+z+z+u4(12)
    return {
        'xyz_type':z+bytes(12),
        'date_time_type':z+bytes(12),
        'text_type':z+b'Demo\0',
        's_15_fixed_16_array_type':z+u4(1024),
        'chromaticity_type':z+u2(1)+u2(1)+u2(42)+u2(10),
        'colorant_order_type':z+u4(2)+b'\0\1',
        'colorant_table_type':z+u4(1)+b'cyan'+bytes(29)+bytes(6),
        'signature_type':z+b'ABCD',
        'measurement_type':z+bytes(24)+u4(1),
        'response_curve_set_16_type':z+u2(1)+u2(1)+u4(16)+b'curve',
        'viewing_conditions_type':z+bytes(24)+u4(1),
    }[ty]

def icc():
    spec=yaml.safe_load((BASE/'formats/ksy/image/icc_4.ksy').read_text())
    table=spec['types']['tag_table']['types']['tag_definition']
    def code(key):
        enum,symbol=key.split('::')
        for n,v in table['enums'][enum].items():
            if (v['id'] if isinstance(v,dict) else v)==symbol:
                return n
        raise ValueError(key)
    signatures=table['instances']['tag_data_element']['type']['cases']
    tags=[]
    assertions={}
    root='chunks[0].body.profile'
    for signature,name in signatures.items():
        for variant,ty in table['types'][name]['seq'][1]['type']['cases'].items():
            for i in range({'curve_type':3,'parametric_curve_type':5,'named_color_2_type':2}.get(ty,1)):
                data=u4(code(variant))+icc_payload(ty,i)
                key=f'{root}.tag_table.tags[{len(tags)}].tag_data_element'
                assertions[key+'.tag_type']=[code(variant)]
                if ty=='multi_localized_unicode_type':
                    assertions[key+'.tag_data.records[0].string_data']=['棱镜']
                if ty=='parametric_curve_type':
                    assertions[key+'.tag_data.parameters.g']=[123]
                tags.append((code(signature),data))
    # Unknown tag and known signature with an unknown tag type.
    tags.extend([(0x01020304,b'opaque'),(tags[0][0],b'????')])
    header=bytearray(128)
    header[8]=4
    header[36:40]=b'acsp'
    base=132+12*len(tags)
    index=u4(len(tags))
    bodies=b''
    for signature,data in tags:
        index+=u4(signature)+u4(base+len(bodies))+u4(len(data))
        bodies+=data
    header[:4]=u4(base+len(bodies))
    icc=bytes(header)+index+bodies
    packed=b'Profile\0\0'+zlib.compress(icc)
    assertions[f'{root}.tag_table.tag_count']=[len(tags)]
    case(PNG,'profile.png',png(2,[(b'iCCP',packed)]),assertions)
    # Additional declarations not reachable through an official PNG switch.
    raw=bytes(14)+u4(1)+bytes(8)+bytes(4)+u2(98)+bytes(8)+bytes(12)+bytes(4)+b'\x7f'
    case('../icc-types-test','icc-primitives.bin',raw,{'values16.values[0]':[98,30,2],'values8.values[0]':[127,len(raw)-1,1]})

if __name__=='__main__':
    network()
    for bits in (32,64):
        for endian in ('le','be'):
            executable(bits,endian)
    case(ELF,'no-sections.elf',(BASE/'samples/header32le.elf').read_bytes(),{'header.entry_point':[0x401000]})
    images()
    icc()
    (DST/'matrix.json').write_text(json.dumps(cases,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(cases)} positive KSY fixtures, {sum(len(c["checks"]) for c in cases)} field assertions')
