"""In-memory encoded executable/archive and private-key safety policy.

No I/O, execution, network access or decoded-buffer persistence. Every string
is inspected irrespective of its field name. Only offending encoded spans (or
key header plus available armor) are replaced; surrounding logged text stays.
Hashes identify the recoverable decoded bytes, not asserted complete files.
"""
import base64
import binascii
import collections
import functools
import hashlib
import re

# Match-only scanner exception metadata must belong to a complete token.
_REDACTION_PREFIX = re.compile(r'REDACTED_(?:KEY_MATERIAL|CREDENTIAL|BINARY) sha256=[0-9a-f]{64}')
_REDACTION_COMPLETE = re.compile(r'\[REDACTED_(?:KEY_MATERIAL|CREDENTIAL|BINARY) sha256=[0-9a-f]{64} len=[0-9]+(?: magic=[A-Za-z0-9_/-]+)?\]')

def assert_redaction_tokens(text):
    """Fail closed on every exceptable prefix outside complete token syntax.

    Slash is retained for existing PE/MZ, zip/JAR and Java-class/Mach-O
    descriptors; no arbitrary magic text, newlines or extra attributes pass.
    Error messages never contain attacker-controlled bytes.
    """
    for match in _REDACTION_PREFIX.finditer(text):
        start = match.start() - 1
        complete = _REDACTION_COMPLETE.match(text, start) if start >= 0 else None
        if complete is None or complete.end() < match.end():
            raise AssertionError('Malformed public redaction token; count-only failure')
    return text

# Minimum candidate size is only that needed for a two-byte magic signature.
_HEX = re.compile(r'0[xX][0-9a-fA-F]{4,}|(?:\\[xX][0-9a-fA-F]{2}){2,}|(?<![0-9a-fA-F])[0-9a-fA-F]{4,}(?![0-9a-fA-F])')
_B64 = re.compile(r'[A-Za-z0-9+/_-]{3,}={0,2}')
_FOLDED = re.compile(r'(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{3,}(?:[ \t\r\n]+[A-Za-z0-9+/_-]{3,})+={0,2}')
# Constructed, rather than embedding literal private-key headers in public code.
_KEY_LABEL = r'(?:[A-Z0-9]+[ -]+)*PRIVATE[ -]+KEY(?:[ -]+BLOCK)?'
_KEY = re.compile(r'-{3,}\s*BEGIN[ \t]+' + _KEY_LABEL + r'\s*-{3,}', re.I)
_END = re.compile(r'-{3,}\s*END[ \t]+' + _KEY_LABEL + r'\s*-{3,}', re.I)
_ARMOR = re.compile(r'(?:[ \t\r\n]|\\[rn]|&#(?:10|13);|&#x(?:a|d);)*([A-Za-z0-9+/_=-]{3,}(?:(?:[ \t\r\n]|\\[rn]|&#(?:10|13);|&#x(?:a|d);)+[A-Za-z0-9+/_=-]{3,})*)')
_SIGS = ((b'MZ','PE/MZ'),(b'\x7fELF','ELF'),
         (b'\xfe\xed\xfa\xce','Mach-O'),(b'\xce\xfa\xed\xfe','Mach-O'),
         (b'\xfe\xed\xfa\xcf','Mach-O'),(b'\xcf\xfa\xed\xfe','Mach-O'),
         (b'\xca\xfe\xba\xbe','Java-class/Mach-O'),(b'\xbe\xba\xfe\xca','Mach-O'),
         (b'\xca\xfe\xba\xbf','Mach-O'),(b'\xbf\xba\xfe\xca','Mach-O'),
         (b'PK\x03\x04','zip/JAR'),(b'PK\x05\x06','zip/JAR'),(b'PK\x07\x08','zip/JAR'),
         (b'\x1f\x8b','gzip'),(b'7z\xbc\xaf\x27\x1c','7z'),
         (b'Rar!\x1a\x07','rar'),(b'MSCF','cab'))

def magic(data):
    for prefix,kind in _SIGS:
        if not data.startswith(prefix):continue
        if kind=='PE/MZ':
            # Two coincidental bytes in a digest/timestamp are not a DOS/PE
            # executable. Validate PE offset/signature or a DOS size header.
            if len(data)<64:continue
            offset=int.from_bytes(data[60:64],'little')
            pe=(64<=offset<=len(data)-4 and data[offset:offset+4]==b'PE\x00\x00')
            pages=int.from_bytes(data[4:6],'little');last=int.from_bytes(data[2:4],'little')
            dos=pages>0 and last<512 and int.from_bytes(data[8:10],'little')>=2 and (pages-1)*512+(last or 512)<=len(data)
            if not (pe or dos):continue
        if kind=='ELF' and (len(data)<16 or data[4] not in (1,2) or data[5] not in (1,2)):continue
        if kind=='Mach-O' and len(data)<28:continue
        if kind=='Java-class/Mach-O' and len(data)<10:continue
        if kind=='gzip' and (len(data)<10 or data[2]!=8 or data[3]&224):continue
        return kind
    if len(data)>=262 and data[257:262]==b'ustar':return 'TAR'
    # Old-style tar has no ustar signature, but a valid header checksum.
    if len(data)>=512:
        try:expected=int(data[148:156].strip(b'\x00 ') or b'0',8)
        except ValueError:expected=0
        if expected and sum(data[:148])+256+sum(data[156:512])==expected:return 'TAR'
    return None

def _metadata(data,kind,encoding):
    return {'sha256':hashlib.sha256(data).hexdigest(),'len':len(data),'magic':kind,'encoding':encoding}

def _decode(token,kind):
    if kind=='hex':
        if token.startswith(('0x','0X')):token=token[2:]
        token=re.sub(r'\\[xX]','',token)
        if len(token)%2:return None
        try:return bytes.fromhex(token)
        except ValueError:return None
    token=''.join(token.split())
    if len(token)%4==1:return None
    try:return base64.b64decode(token+'='*((-len(token))%4),altchars=b'-_',validate=True)
    except (ValueError,binascii.Error):return None

def _key_spans(text):
    for match in _KEY.finditer(text):
        end=match.end();payload=''
        armor=_ARMOR.match(text,end)
        if armor:
            payload=armor[1];end=armor.end()
        # Attacker XML may splice a header into markup/shell text before the
        # available armor, with no footer. Remove the header through the next
        # substantial armor run rather than leaving that key-looking fragment.
        if len(''.join(payload.split()))<16:
            nearby=re.search(r'[A-Za-z0-9+/_-]{32,}={0,2}',text[match.end():match.end()+8192])
            if nearby:
                payload=nearby.group();end=match.end()+nearby.end()
                folded_armor=_ARMOR.match(text,match.end()+nearby.start())
                if folded_armor:payload=folded_armor[1];end=folded_armor.end()
        # Normal complete PEM/PGP armor, including PGP metadata/blank lines.
        footer=_END.search(text,match.end())
        if footer and not any(c in text[match.end():footer.start()] for c in '<>'):
            end=footer.end()
            body=text[match.end():footer.start()]
            lines=[line.strip() for line in body.splitlines() if ':' not in line and not line.startswith('=')]
            payload=''.join(lines)
        normalized=re.sub(r'\\[rn]|&#(?:10|13);|&#x(?:a|d);','',payload,flags=re.I)
        data=_decode(''.join(normalized.split()),'base64') if normalized else None
        # Truncated/non-decodable key armor: hash the exact redacted UTF-8 span.
        if data is None:data=text[match.start():end].encode('utf-8','surrogatepass')
        meta={'sha256':hashlib.sha256(data).hexdigest(),'len':len(data),'kind':'key_material'}
        yield match.start(),end,meta

def _inspect(text,depth=0):
    spans=[]
    if 'PRIVATE' in text.upper() and 'BEGIN' in text.upper():spans.extend(_key_spans(text))
    occupied=[(a,b) for a,b,_ in spans]
    candidates=[];fold_possible=any(c in text for c in '\n\r\t ')
    for regex,kind in ((_HEX,'hex'),(_B64,'base64')):
        for match in regex.finditer(text):
            candidates.append((match.start(),match.end(),kind,match.group()))
            if kind=='base64' and fold_possible:
                prefix=_decode(match.group(),'base64')
                if prefix and any(prefix.startswith(sig) for sig,_ in _SIGS):
                    # A MIME-folded payload may follow a plain command word;
                    # begin at its own token, not at an earlier English word.
                    folded=_FOLDED.match(text,match.start())
                    if folded:candidates.append((folded.start(),folded.end(),'base64',folded.group()))
    # Joined whitespace-folded candidates are needed for MIME/PEM-style bodies.
    if fold_possible:
        for match in _FOLDED.finditer(text):candidates.append((match.start(),match.end(),'base64',match.group()))
        compact=''.join(text.split())
        if compact and len(compact)%2==0 and re.fullmatch(r'(?:0[xX])?[0-9a-fA-F]+',compact):
            candidates.append((0,len(text),'hex',compact))
    for start,end,kind,token in candidates:
        if any(start<b and end>a for a,b in occupied):continue
        data=_decode(token,kind)
        if data is None:continue
        filetype=magic(data)
        if filetype:
            spans.append((start,end,_metadata(data,filetype,kind)));continue
        # Reversible nested encodings cannot bypass the content gate. Only
        # ASCII wrappers shrink on recursive decoding; recursion is bounded.
        if depth<8 and len(data)<len(token) and data.isascii() and len(data)>=3:
            decoded=data.decode('ascii')
            # Signature-prefixed/armor/encoded nested wrappers only; no payload execution.
            nested=_inspect(decoded,depth+1)
            if nested:
                for _,_,meta in nested:
                    spans.append((start,end,{**meta,'encoding':kind+'-nested'}))
    # Prefer the longest candidate for overlaps, retaining every distinct span.
    chosen=[]
    for start,end,meta in sorted(spans,key=lambda item:(-(item[1]-item[0]),item[0])):
        if not any(start<b and end>a for a,b,_ in chosen):chosen.append((start,end,meta))
    return tuple(sorted(chosen,key=lambda item:item[0]))

@functools.lru_cache(maxsize=32768)
def _small(text):return _inspect(text)

def inspect_text(text):
    return _small(text) if len(text)<=1024 else _inspect(text)

def repair_text(text):
    spans=inspect_text(text)
    for start,end,meta in reversed(spans):
        if meta.get('kind')=='key_material':
            token='[REDACTED_KEY_MATERIAL sha256='+meta['sha256']+' len='+str(meta['len'])+']'
        else:
            token='[REDACTED_BINARY sha256='+meta['sha256']+' len='+str(meta['len'])+' magic='+meta['magic']+']'
        text=text[:start]+token+text[end:]
    return text,[dict(meta) for _,_,meta in spans]

class ContentPolicy:
    def __init__(self):self.counts=collections.Counter();self.fields=collections.Counter();self.findings=[]
    def string(self,text,path=(),repair=False):
        spans=inspect_text(text)
        if not spans:return text
        for _,_,meta in spans:
            label='key_material' if meta.get('kind')=='key_material' else 'encoded_binary'
            self.counts[label]+=1;self.fields['.'.join(path)]+=1
            self.findings.append({**meta,'field':'.'.join(path)})
        return repair_text(text)[0] if repair else text
    def walk(self,value,path=(),repair=False):
        if isinstance(value,str):return self.string(value,path,repair)
        if isinstance(value,list):
            out=[self.walk(item,path+('[]',),repair) for item in value]
            return out if repair else value
        if isinstance(value,dict):
            out={}
            for key,item in value.items():
                # Keys are also public text; do not silently mutate identifiers.
                if inspect_text(str(key)):raise AssertionError('Unsafe public dictionary key; counts only')
                out[key]=self.walk(item,path+(str(key),),repair)
            return out if repair else value
        return value
    def evidence(self):return {'counts':dict(self.counts),'fields':dict(self.fields)}
    def assert_clean(self):
        if any(self.counts.values()):raise AssertionError('Executable/archive or private-key content gate failed; counts only')
        return self.evidence()
