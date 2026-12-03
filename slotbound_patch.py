"""Prepare Slotbound SBDAT008 patches from original EXE/DAT and a Steam emulator DLL.
Python 3.10+ and cryptography. Input files are never overwritten or executed.
"""
import argparse
import hashlib
import hmac
import json
from pathlib import Path
import re
import struct
import sys

VERSION = '0.2'


class Unsupported(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Unsupported(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class PE:
    def __init__(self, data, dll=False):
        self.data = data
        require(len(data) >= 256 and data[:2] == b'MZ', 'Not a PE file')
        pe = self.u32(0x3c)
        require(pe + 24 <= len(data) and data[pe:pe+4] == b'PE\0\0', 'Invalid PE header')
        require(self.u16(pe+4) == 0x8664, 'Only Windows x64 is supported')
        require(bool(self.u16(pe+22) & 0x2000) == dll, 'Expected a DLL' if dll else 'Expected an EXE')
        optional, size = pe+24, self.u16(pe+20)
        require(size >= 120 and optional+size <= len(data) and self.u16(optional) == 0x20b, 'Invalid PE32+ header')
        self.base = self.u64(optional+24)
        self.export_rva = self.u32(optional+112) if self.u32(optional+108) else 0
        self.sections = []
        count = self.u16(pe+6)
        require(1 <= count <= 96 and optional+size+40*count <= len(data), 'Invalid PE sections')
        for i in range(count):
            entry = optional+size+40*i
            virtual, rva, raw_size, raw = struct.unpack_from('<4I', data, entry+8)
            flags = self.u32(entry+36)
            require(raw+raw_size <= len(data), 'PE section exceeds file')
            self.sections.append((rva, raw, raw_size, flags))

    def number(self, fmt, at):
        require(0 <= at <= len(self.data)-struct.calcsize(fmt), 'Truncated PE data')
        return struct.unpack_from(fmt, self.data, at)[0]

    def u16(self, at): return self.number('<H', at)
    def u32(self, at): return self.number('<I', at)
    def u64(self, at): return self.number('<Q', at)

    def offset(self, rva, length=1, executable=None):
        for start, raw, size, flags in self.sections:
            if start <= rva and rva+length <= start+size:
                if executable is not None:
                    require(bool(flags & 0x20000000) == executable, 'Unexpected code/data section')
                return raw+rva-start
        raise Unsupported(f'Unmapped RVA: {rva:#x}')

    def rva(self, offset):
        for start, raw, size, flags in self.sections:
            if raw <= offset < raw+size:
                return start+offset-raw
        raise Unsupported(f'Unmapped file offset: {offset:#x}')

    def read(self, rva, length, executable=None):
        at = self.offset(rva, length, executable)
        return self.data[at:at+length]

    def code_matches(self, pattern):
        matches = []
        for rva, raw, size, flags in self.sections:
            if flags & 0x20000000:
                matches.extend((raw+m.start(), m) for m in pattern.finditer(self.data[raw:raw+size]))
        return matches

    def call_target(self, at):
        require(self.data[at] == 0xe8, 'Expected a direct call')
        target = self.rva(at)+5+self.number('<i', at+1)
        self.offset(target, executable=True)
        return target

    def exports(self):
        require(self.export_rva, 'DLL has no exports')
        entry = self.offset(self.export_rva, 40)
        count, names = self.u32(entry+24), self.u32(entry+32)
        require(1 <= count <= 100000, 'Invalid export table')
        table = self.offset(names, 4*count)
        result = set()
        for i in range(count):
            at = self.offset(self.u32(table+4*i))
            end = self.data.find(b'\0', at, at+256)
            require(end >= at, 'Invalid export name')
            result.add(self.data[at:end])
        return result


MASTER = re.compile(
    rb'\x48\x8d\x8d(?P<ctx>.{4})\xe8.{4}\x41\xb8\x20\x00\x00\x00'
    rb'\x48\x8d\x95(?P<combined>.{4})\x48\x8d\x8d(?P=ctx)\xe8.{4}'
    rb'\x41\xb8\x60\x00\x00\x00\x48\x8d\x95(?P<input>.{4})'
    rb'\x48\x8d\x8d(?P=ctx)\xe8.{4}\x48\x8d\x95(?P<output>.{4})'
    rb'\x48\x8d\x8d(?P=ctx)\xe8.{4}(?:\x33\xc0|\x31\xc0)', re.DOTALL)
XOR = re.compile(
    rb'\x0f\xb6\x8c\x3a(?P<b>.{4})\x0f\xb6\x84\x3a(?P<a>.{4})'
    rb'\x32\xc8\x88\x8c\x15(?P<dest>.{4})'
    rb'\x40\x88\xb4\x3a(?P=a)\x40\x88\xb4\x3a(?P=b)'
    rb'\x48\xff\xc2\x48\x83\xfa\x20\x72\xce', re.DOTALL)
SALT = re.compile(
    rb'\x0f\xb6\x84\x39(?P<salt>.{4})\x88\x84\x0d(?P<dest>.{4})'
    rb'\x40\x88\xb4\x39(?P=salt)\x48\xff\xc1\x48\x83\xf9\x20\x72\xe0', re.DOTALL)
CONTEXT = re.compile(
    rb'\x41\xb8(?P<length>.{4})\x48\x8d\x15(?P<relative>.{4})'
    rb'\x48\x8d\x4c\x24(?P<stack>.)\xe8.{4}\x45\x33\xc0'
    rb'\x48\x8d\x4c\x24(?P=stack)\x33\xd2\xe8.{4}', re.DOTALL)


def unique(items, description):
    require(len(items) == 1, f'{description}: expected one match, found {len(items)}. '
            'Use an original EXE; a changed loader needs a new signature.')
    return items[0]


def discover(pe):
    start, match = unique(pe.code_matches(MASTER), 'DAT key code')
    require(match.end()-match.start() == 83, 'Unexpected key code length')
    displacements = {n: int.from_bytes(match[n], 'little', signed=True) for n in ('ctx','combined','input','output')}
    require(all(0 <= value <= 0x100000 for value in displacements.values()), 'Unsupported stack layout')
    require(len(set(displacements.values())) == 4, 'Overlapping stack buffers')
    calls = [pe.call_target(start+i) for i in (7,32,57,76)]
    require(calls[1] == calls[2] and len(set(calls)) == 3, 'SHA call layout changed')
    window_start = max(start-256, 0)
    window = pe.data[window_start:start]
    xor = unique(list(XOR.finditer(window)), 'Secret XOR loop')
    salt = unique(list(SALT.finditer(window)), 'Salt loop')
    require(xor['dest'] == match['combined'], 'Secret buffer changed')
    require(int.from_bytes(salt['dest'], 'little') == displacements['input']+64, 'Salt buffer changed')
    base_leas = [window_start+m.start() for m in re.finditer(rb'\x48\x8d\x3d....', window, re.DOTALL)]
    require(any(pe.rva(at)+7+pe.number('<i',at+3) == 0 for at in base_leas), 'Image base addressing changed')
    constants = [int.from_bytes(xor[n], 'little') for n in ('a','b')] + [int.from_bytes(salt['salt'],'little')]
    require(all(abs(a-b) >= 32 for i,a in enumerate(constants) for b in constants[i+1:]), 'Overlapping constants')
    a, b, salt_bytes = [pe.read(rva,32,executable=False) for rva in constants]
    contexts = []
    for at, candidate in pe.code_matches(CONTEXT):
        length = int.from_bytes(candidate['length'], 'little')
        if not 1 <= length <= 128:
            continue
        rva = pe.rva(at)+13+int.from_bytes(candidate['relative'],'little',signed=True)
        value = pe.read(rva,length,executable=False)
        if value.startswith(b'slotbound:index:'):
            require(pe.call_target(at+18) == pe.call_target(at+33), 'HMAC call layout changed')
            contexts.append((rva,value))
    context_rva, context = unique(contexts, 'Index HMAC context')
    # Find the runtime record by its UTF-16 filename and image-base pointer.
    records = []
    name = 'steam_api64.dll\0'.encode('utf-16le')
    for string in re.finditer(re.escape(name), pe.data):
        pointer = struct.pack('<Q',pe.base+pe.rva(string.start()))
        for found in re.finditer(re.escape(pointer), pe.data):
            at = found.start()
            try:
                pe.read(pe.rva(at),48,executable=False)
            except Unsupported:
                continue
            if at % 8 == 0 and 0 < pe.u64(at+40) <= 512*1024**2 and pe.data[at+8:at+40] != bytes(32):
                records.append(at)
    record = unique(records, 'Steam runtime record')
    return {'codeOffset':start, 'outputDisplacement':displacements['output'], 'runtimeRecord':record,
            'constantRvas':constants, 'contextRva':context_rva, 'context':context,
            'combined':bytes(x^y for x,y in zip(a,b)), 'salt':salt_bytes}


def dat_index(path, exe_length):
    with path.open('rb') as stream:
        header = stream.read(88)
        require(len(header) == 88 and header[:8] == b'SBDAT008', 'Only SBDAT008 is supported')
        require(struct.unpack_from('<Q',header,8)[0] == exe_length, 'EXE length does not match DAT')
        length = path.stat().st_size
        require(struct.unpack_from('<Q',header,16)[0]+140 == length, 'Invalid DAT payload size')
        size = struct.unpack_from('<I',header,84)[0]
        require(48 <= size <= 1048576 and 88+size <= length-56, 'Invalid DAT index length')
        ciphertext = stream.read(size)
        stream.seek(-56,2)
        require(stream.read(56) == header[:56], 'DAT header/trailer mismatch')
    return header, ciphertext


def build(exe, dat, emulator):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.exceptions import InvalidTag
    except ImportError:
        raise Unsupported('Install the dependency: py -m pip install cryptography') from None
    original, dll = exe.read_bytes(), emulator.read_bytes()
    pe, dll_pe = PE(original), PE(dll,dll=True)
    exports = dll_pe.exports()
    require({b'SteamAPI_Init',b'SteamAPI_Shutdown',b'SteamAPI_RunCallbacks'} <= exports,
            'Select an x64 Steam API DLL with SteamAPI_Init, SteamAPI_Shutdown and SteamAPI_RunCallbacks')
    layout = discover(pe)
    header, ciphertext = dat_index(dat,len(original))
    master = hashlib.sha256(layout['combined']+hashlib.sha256(original).digest()+header[24:56]+layout['salt']).digest()
    index_key = hmac.new(master,layout['context'],hashlib.sha256).digest()
    try:
        plain = AESGCM(index_key).decrypt(header[56:68],ciphertext+header[68:84],header[:56]+header[84:88])
        require(len(plain) == len(ciphertext), 'Unexpected authenticated index length')
        del plain
    except InvalidTag:
        raise Unsupported('DAT authentication failed: EXE/DAT do not match, or the loader format changed.') from None
    code = b''.join(b'\x48\xb8'+master[i:i+8]+b'\x48\x89\x85'+struct.pack('<i',layout['outputDisplacement']+i)
                    for i in range(0,32,8)) + b'\x90'*13
    require(len(code) == 81, 'Unexpected replacement length')
    candidate, patches = bytearray(original), []
    for name, at, value in (('DAT master key',layout['codeOffset'],code),
                            ('Emulator SHA256',layout['runtimeRecord']+8,hashlib.sha256(dll).digest()),
                            ('Emulator length',layout['runtimeRecord']+40,struct.pack('<Q',len(dll)))):
        require(all(at+len(value) <= p['offset'] or p['offset']+p['length'] <= at for p in patches), 'Overlapping patches')
        patches.append({'name':name,'offset':at,'fileOffset':hex(at),'startEA':hex(pe.base+pe.rva(at)),
                        'endEAInclusive':hex(pe.base+pe.rva(at)+len(value)-1),'length':len(value),
                        'originalHex':original[at:at+len(value)].hex(' ').upper(),'newHex':value.hex(' ').upper()})
        candidate[at:at+len(value)] = value
    require(len(candidate) == len(original), 'EXE length changed')
    with dat.open('rb') as stream:
        dat_hash = hashlib.file_digest(stream,'sha256').hexdigest() if hasattr(hashlib,'file_digest') else stream_sha(stream)
    report = {'tool':'Slotbound Emulator Patch Helper','version':VERSION,'format':'SBDAT008',
              'originalExe':str(exe),'originalExeSha256':sha(original),'dat':str(dat),'datSha256':dat_hash,
              'emu':str(emulator),'emuSha256':sha(dll),'emuLength':len(dll),
              'patchedExeSha256':sha(candidate),'exeLength':len(candidate),'masterKeyHex':master.hex(),
              'metadataAuthenticated':True,'gameLaunched':False,'inputFilesModified':False,
              'discovered':{'constantRvas':[hex(v) for v in layout['constantRvas']],
                            'contextRva':hex(layout['contextRva']),'context':layout['context'].decode('ascii'),
                            'masterStackDisplacement':hex(layout['outputDisplacement'])},'patches':patches}
    return report, bytes(candidate), dll


def stream_sha(stream):
    result = hashlib.sha256()
    for block in iter(lambda:stream.read(1024*1024),b''):
        result.update(block)
    return result.hexdigest()


def write_output(out, report, candidate, dll, plan_only=False):
    require(not out.exists() and not out.is_symlink(), 'Output already exists; choose another --out directory')
    out.mkdir(parents=True,exist_ok=False)
    text = [f"Slotbound Emulator Patch Helper {VERSION}",f"EXE: {report['originalExeSha256']}",
            f"DAT: {report['datSha256']}",f"Emulator: {report['emuSha256']} ({report['emuLength']} bytes)",
            f"Patched EXE: {report['patchedExeSha256']} ({report['exeLength']} bytes)",
            'DAT index authentication: PASS. Game launch: NOT TESTED.',
            'VA addresses use the original PE image base. End EA below is inclusive.','']
    for patch in report['patches']:
        text += [patch['name'],f"EA {patch['startEA']} .. {patch['endEAInclusive']}; file offset {patch['fileOffset']}; {patch['length']} bytes"]
        raw = bytes.fromhex(patch['newHex'])
        text += [raw[i:i+16].hex(' ').upper() for i in range(0,len(raw),16)] + ['']
    text += ['Input EXE/DAT/DLL were not modified.','Use the matching DAT, and include the emulator configuration and any additional files it requires.']
    (out/'PATCHES.txt').write_text('\n'.join(text)+'\n',encoding='utf-8')
    if not plan_only:
        for name, content in (('Slotbound.exe',candidate),('steam_api64.dll',dll)):
            with (out/name).open('xb') as stream:
                stream.write(content)
            require(sha((out/name).read_bytes()) == sha(content),'Output verification failed: '+name)
    report = dict(report,outputContainsPatchedFiles=not plan_only)
    (out/'PATCHES.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')


def main(argv=None):
    parser = argparse.ArgumentParser(description='Slotbound SBDAT008: original EXE/DAT + Steam emulator -> patched copy and patch report.')
    parser.add_argument('game',type=Path,help='Game folder containing Slotbound.dat and the original Slotbound.exe')
    parser.add_argument('--emu',type=Path,required=True,help='Selected x64 Steam emulator DLL (copied as steam_api64.dll)')
    parser.add_argument('--exe',type=Path,help='Original EXE elsewhere, if the game EXE has already been patched')
    parser.add_argument('--out',type=Path,required=True,help='New output directory (must not exist)')
    parser.add_argument('--plan-only',action='store_true',help='Write reports only, without EXE/DLL copies')
    args = parser.parse_args(argv)
    try:
        exe = (args.exe or args.game/'Slotbound.exe').resolve(strict=True)
        dat, emulator = (args.game/'Slotbound.dat').resolve(strict=True), args.emu.resolve(strict=True)
        out = args.out.absolute()
        require(not out.exists() and not out.is_symlink(),'Output already exists; choose another --out directory')
        report, candidate, dll = build(exe,dat,emulator)
        write_output(out,report,candidate,dll,args.plan_only)
        print(f"OK: {out}\nPatched EXE SHA256: {report['patchedExeSha256']}\nDAT authentication: PASS; game launch: NOT TESTED")
        return 0
    except (Unsupported,OSError,struct.error,UnicodeError) as error:
        print(f'ERROR: {error}',file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
