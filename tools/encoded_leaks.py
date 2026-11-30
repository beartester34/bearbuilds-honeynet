"""In-memory reversible-field inspection; no file, socket or process I/O.

Unchanged fields remain byte-for-byte unchanged. Digests are inspected, not
interpreted as executable content. Whitespace in hex/base64 is permitted.
"""
import base64
import binascii
import collections
import functools
import json
import re

_HEX = re.compile(r'(?:[0-9a-fA-F]{2}\s*)+')
_B64 = re.compile(r'[A-Za-z0-9+/_-]+={0,2}')
_HEX_RUN = re.compile(r'(?:[0-9a-fA-F]{2}){4,}')

class MarkerPolicy:
    def __init__(self, rules):
        self.rules = list(rules)
        self.patterns = [(label, re.compile(pattern, re.I), replacement)
                         for label, pattern, replacement in self.rules]
        self.union = re.compile('|'.join('(?:'+p+')' for _,p,_ in self.rules), re.I)

    def search(self, text):
        if hasattr(self,'contextual_rx'):
            match=self.contextual_rx.search(text)
            if match:return match
            if '%' in text:
                from urllib.parse import unquote
                if self.contextual_rx.search(unquote(text)):return self.union.search(unquote(text))
        if hasattr(self,'literal_fast') and text.isascii():
            if next(self.literal_fast.iter(text.lower()),None) is not None:
                return self.literal_rx.search(text)
            if '%' not in text:return None
            from urllib.parse import unquote
            decoded=unquote(text)
            if decoded.isascii() and next(self.literal_fast.iter(decoded.lower()),None) is None:return None
            return self.union.search(text)
        if hasattr(self,'literal_rx'):
            match=self.literal_rx.search(text)
            if match or '%' not in text:
                return match
        return self.union.search(text)

    def hits(self, text):
        if not self.search(text):
            return {}
        return {label: len(list(pattern.finditer(text)))
                for label,pattern,_ in self.patterns if pattern.search(text)}

    def scrub_text(self, text):
        if not self.search(text):
            return text
        for _,pattern,replacement in self.patterns:
            text = pattern.sub(replacement, text)
        return text

@functools.lru_cache(maxsize=16384)
def _small_codecs(text, hint):
    return tuple(_codecs_uncached(text,hint))

def codecs(text, hint=''):
    return _small_codecs(text,hint) if len(text)<=512 else tuple(_codecs_uncached(text,hint))

def _codecs_uncached(text,hint):
    compact=''.join(text.split())
    if not compact:
        return
    hextext=compact[2:] if compact.startswith(('0x','0X')) else compact
    if len(hextext)>=4 and len(hextext)%2==0 and _HEX.fullmatch(hextext):
        try:
            yield ('hex',bytes.fromhex(hextext),'0x' if compact.startswith(('0x','0X')) else '')
        except ValueError:
            pass
    explicit=any(x in hint for x in ('base64','b64'))
    if len(compact)>= (4 if explicit else 8) and len(compact)%4!=1 and _B64.fullmatch(compact):
        try:
            data=base64.b64decode(compact+'='*((-len(compact))%4),altchars=b'-_',validate=True)
            # Canonical roundtrip excludes arbitrary invalid padding bits.
            canonical=base64.b64encode(data).decode()
            normalized=compact.replace('-','+').replace('_','/')
            if canonical.rstrip('=')==normalized.rstrip('='):
                yield ('base64',data,'urlsafe' if '-' in compact or '_' in compact else '')
        except (ValueError,binascii.Error):
            pass

def _encode(data, kind, style, original, policy):
    if kind=='hex':
        value=data.hex()
        letters=''.join(c for c in original if c.isalpha())
        if letters and letters.upper()==letters:
            value=value.upper()
        value=style+value
        return value
    encode=base64.urlsafe_b64encode if style=='urlsafe' else base64.b64encode
    value=encode(data).decode('ascii')
    if len(''.join(original.split()))%4:
        value=value.rstrip('=')
    return value

class EncodedInspector:
    def __init__(self, policy, scrub_string=None):
        self.policy=policy
        self.scrub_string=scrub_string or (lambda s,path:policy.scrub_text(s))
        self.counts=collections.Counter()
        self.marker_hits=collections.Counter()

    def string(self,text,path=(),hint='',repair=False,depth=0):
        original=text
        for kind,data,style in codecs(text,hint):
            self.counts[kind+'_fields']+=1
            decoded=data.decode('utf-8','surrogateescape')
            hits=self.policy.hits(decoded)
            if hits:
                self.counts['decoded_hit_fields']+=1
                self.marker_hits.update(hits)
            changed=decoded
            if repair and hits:
                changed=self.scrub_string(decoded,('decoded_field',))
            # Inspect nested whole-value encodings and encoded JSON structures.
            if depth<8 and len(decoded)<len(text):
                changed=self.string(changed,path,hint,repair,depth+1)
                if changed.lstrip().startswith(('{','[')):
                    try:
                        obj=json.loads(changed)
                    except (ValueError,RecursionError):
                        pass
                    else:
                        fixed=self.walk(obj,path,repair,depth+1)
                        if repair and fixed!=obj:
                            changed=json.dumps(fixed,ensure_ascii=True,separators=(',',':'))
            elif depth>=8 and codecs(decoded,hint):
                self.counts['depth_limit_fields']+=1
            if repair and changed!=decoded:
                text=_encode(changed.encode('utf-8','surrogateescape'),kind,style,text,self.policy)
                self.counts['encoded_fields_changed']+=1
                break
        # Earlier literal scrubbers may have inserted placeholders into hex.
        # Scan every still-decodable run without restoring/redesigning the field.
        if not any(c[0]=='hex' for c in codecs(original,hint)) and ('hex' in hint or (path and str(path[-1])=='raw_data')):
            self.counts['noncanonical_hex_fields']+=1
            def fragment(match):
                return self.string(match.group(),path,'hex',repair,depth+1)
            if repair:
                text=_HEX_RUN.sub(fragment,text)
            else:
                for match in _HEX_RUN.finditer(text):fragment(match)
        return text

    def walk(self,value,path=(),repair=False,depth=0):
        if isinstance(value,str):
            return self.string(value,path,str(path[-1]).lower() if path else '',repair,depth)
        if isinstance(value,list):
            result=[self.walk(x,path,repair,depth) for x in value]
            return result if repair else value
        if isinstance(value,dict):
            out={}
            encoding=str(value.get('encoding',value.get('body_encoding',''))).lower()
            for key,item in value.items():
                if isinstance(item,str):
                    hint=str(key).lower()+' '+str(value.get(str(key)+'_encoding',encoding)).lower()
                    fixed=self.string(item,path+(str(key),),hint,repair,depth)
                else:
                    fixed=self.walk(item,path+(str(key),),repair,depth)
                out[key]=fixed
            return out if repair else value
        return value

    def evidence(self):
        return {'counts':dict(self.counts),'marker_hits':dict(self.marker_hits)}
