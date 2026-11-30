"""Public raw-byte allowlist and decoded leak gate. No I/O or execution.

Raw hex/byte keys are removed. Their scrubbed-byte descriptors live in a
raw_metadata list, with source_field preserving provenance as a label only.
Parsed fields and benign base64 are unchanged. Decoded bytes stay in memory.
"""
import base64
import collections
import hashlib
import json
import re
try:
    from .encoded_leaks import codecs
    from .public_content import ContentPolicy
except ImportError:
    from encoded_leaks import codecs
    from public_content import ContentPolicy

_DIGEST_KEYS={'sha256','sha1','md5','raw_sha256','body_sha256','payload_sha256','file_sha256'}
_RAW_KEYS={'raw_data','first_bytes_hex','raw_hex_prefix','raw_bytes','packet_bytes',
           'packet_data','wire_bytes','raw_packet','raw_packet_bytes','raw_payload_bytes'}
_TOKEN=re.compile(r'(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{8,}={0,2}(?![A-Za-z0-9+/_=-])')
_HEX=re.compile(r'[0-9a-fA-F]*')
_STUB=re.compile(r'"raw_sha256"\s*:\s*"([0-9a-f]{64})"')


def raw_key(key,value=None,encoding='',path=()):
    """Classify the captured-byte role, not whether text happens to be hex.

    Parsed targets/arguments, headers and body text are not packet previews.
    Numeric byte counters and descriptor provenance labels are metadata.
    """
    key=str(key).lower()
    if key in _DIGEST_KEYS:return False
    if isinstance(value,(int,float,bool)) and (key.startswith('bytes_') or key.endswith(('_bytes','_count','_length','_len','_captured','_received','_saved'))):return False
    if key in {'raw_target','raw_argv','raw_metadata','source_field','raw_len'}:return False
    if any(part in {'headers','header_pairs'} for part in path):return False
    if key in {'raw','wire_data','packet','packet_text','wire_text','raw_text','raw_preview','byte_preview','bytes_preview'}:return True
    words=set(re.split(r'[^a-z0-9]+',key))
    if (words & {'byte','bytes','packet','wire','hexdump'} and
            words & {'first','initial','preview','prefix','sample','dump','text','raw','captured'}):return True
    if words & {'raw','captured'} and words & {'preview','text','dump','prefix'}:return True
    if words & {'payload','data','capture','buffer','response','request'} and words & {'preview','prefix','dump'}:return True
    if key in _RAW_KEYS or 'hex' in key:return True
    if ('bytes' in key and not isinstance(value,(int,float,bool)) and
            not key.endswith(('_count','_length','_len','_captured','_received','_saved'))):return True
    if key in {'raw','data','payload','content','body'} and 'hex' in str(encoding).lower():return True
    return False


def raw_stub(value):
    if not isinstance(value,dict) or set(value) not in ({'raw_sha256','raw_len'},{'source_field','raw_sha256','raw_len'}):return False
    return (isinstance(value.get('raw_sha256'),str) and re.fullmatch('[0-9a-f]{64}',value['raw_sha256']) is not None and
            type(value.get('raw_len')) is int and value['raw_len']>=0 and
            ('source_field' not in value or isinstance(value['source_field'],str)))


def binary_stub(value):
    return (isinstance(value,dict) and set(value)=={'redacted','sha256','size','magic'} and
            value.get('redacted')=='binary_payload' and isinstance(value.get('sha256'),str) and
            re.fullmatch('[0-9a-f]{64}',value['sha256']) is not None and type(value.get('size')) is int and value['size']>=0 and
            value.get('magic') in {'ELF','PE/MZ','Mach-O','gzip','zip','zip-embedded','7z','rar','TAR','script','ELF-embedded'})


def decode_raw(value,replacements=(),text_preview=False):
    if isinstance(value,str):
        if text_preview:
            # Byte-text loggers map bytes through Latin-1. If Unicode beyond
            # that range exists, only the available UTF-8 rendering is known.
            try:return value.encode('latin1'),False
            except UnicodeEncodeError:return value.encode('utf-8','surrogatepass'),False
        compact=''.join(value.split())
        if compact.startswith(('0x','0X')):compact=compact[2:]
        # Earlier conservative scrubbing replaced literal hex digits, not bytes.
        # This unambiguous inversion is performed only in a raw-hex field and
        # only if it makes a valid even-length hex sequence. No restore access.
        recovered=compact
        for placeholder,digits in replacements:recovered=recovered.replace(placeholder,digits)
        if len(recovered)%2==0 and _HEX.fullmatch(recovered):
            return bytes.fromhex(recovered), recovered!=compact
        raise ValueError('Non-recoverable raw hex field; private investigation required')
    if isinstance(value,list) and all(type(x) is int and 0<=x<=255 for x in value):return bytes(value),False
    raise ValueError('Unsupported raw-byte field; private investigation required')


def encode_like(data,kind,style,original):
    if kind=='hex':return style+data.hex()
    encoder=base64.urlsafe_b64encode if style=='urlsafe' else base64.b64encode
    text=encoder(data).decode('ascii')
    return text if original.rstrip().endswith('=') else text.rstrip('=')


class PublicRawPolicy:
    def __init__(self,policy,scrub_string=None):
        self.policy=policy
        self.content=ContentPolicy()
        self.scrub_string=scrub_string or (lambda text,path:policy.scrub_text(text))
        self.counts=collections.Counter();self.markers=collections.Counter();self.fields=collections.Counter()
        self.clean_decoded=set();self.safe_keys=set()
        self.port_labels={label for label,pattern,replacement in policy.rules if replacement=='ADMIN_PORT'}
        self.legacy_digits=[(replacement,pattern.split('|',1)[0]) for label,pattern,replacement in policy.rules if replacement=='ADMIN_PORT' and re.fullmatch('[0-9a-fA-F]+',pattern.split('|',1)[0])]

    def decoded(self,data,repair=False,depth=0):
        if not repair and data in self.clean_decoded:return data,False
        text=data.decode('utf-8','surrogateescape')
        hits=self.policy.hits(text)
        if hits:self.markers.update(hits);self.counts['decoded_marker_layers']+=1
        changed=self.scrub_string(text,('decoded_field',)) if repair else text
        if depth>=12:
            if codecs(text) or _TOKEN.search(text):raise ValueError('Encoded nesting exceeds audited depth')
            return changed.encode('utf-8','surrogateescape'),bool(hits)
        found=bool(hits)
        # Nested whole-value encodings and inert embedded encoding tokens.
        candidates=list(codecs(text))
        if candidates:
            for kind,child,style in candidates:
                if len(child)>=len(data):continue
                cleaned,hit=self.decoded(child,repair,depth+1)
                found|=hit
                if repair and cleaned!=child:
                    changed=encode_like(cleaned,kind,style,text);break
        else:
            def token(match):
                nonlocal found
                original=match.group()
                for kind,child,style in codecs(original):
                    if len(child)>=len(original):continue
                    cleaned,hit=self.decoded(child,repair,depth+1)
                    found|=hit
                    if repair and cleaned!=child:return encode_like(cleaned,kind,style,original)
                return original
            changed=_TOKEN.sub(token,changed)
        if not repair and not found and len(data)<=512:
            if len(self.clean_decoded)>=32768:self.clean_decoded.clear()
            self.clean_decoded.add(data)
        return changed.encode('utf-8','surrogateescape'),found

    def descriptor(self,data):
        cleaned,_=self.decoded(data,repair=True)
        self.counts['hash_stubs_created']+=1
        return {'raw_sha256':hashlib.sha256(cleaned).hexdigest(),'raw_len':len(cleaned)}

    def string(self,text,path,encoding='',repair=False):
        text=self.content.string(text,path,repair)
        candidates=codecs(text,encoding)
        hint=str(path[-1]).lower() if path else ''
        digest_lengths={'sha256':64,'sha1':40,'md5':32,'raw_sha256':64,'body_sha256':64,'payload_sha256':64,'file_sha256':64}
        is_digest=(hint in digest_lengths and len(text)==digest_lengths[hint] and re.fullmatch('[0-9a-fA-F]+',text) is not None)
        for kind,data,style in candidates:
            self.counts[kind+'_fields_inspected']+=1
            _,hit=self.decoded(data)
            if hit:
                self.counts['decoded_marker_fields']+=1
                if repair:
                    self.counts['base64_marker_stubs' if kind=='base64' else 'other_encoded_marker_stubs']+=1
                    return self.descriptor(data)
        plain=self.policy.hits(text) if not is_digest else {}
        # A four-digit spelling collision in valid base64 is not decoded data.
        # Exact private endpoint/secret strings never receive this exception.
        coincidence=bool(candidates and plain and set(plain)<=self.port_labels and not text.isdecimal())
        if coincidence:self.counts['benign_encoded_spelling_collisions']+=1;plain={}
        if plain:self.counts['plain_marker_fields']+=1;self.markers.update(plain)
        fixed=self.scrub_string(text,path) if repair and plain else text
        if repair and fixed!=text:self.counts['plain_fields_changed']+=1
        if not candidates:
            # Scan the plain-scrubbed result independently: mixed plain and
            # encoded markers must not leave a marker-bearing embedded token.
            probe=fixed if repair else self.policy.scrub_text(text)
            _,hit=self.decoded(probe.encode('utf-8','surrogateescape'))
            if hit:
                self.counts['embedded_encoded_marker_fields']+=1
                if repair:return self.descriptor(text.encode('utf-8','surrogateescape'))
        return fixed

    def walk(self,value,path=(),repair=False):
        if raw_stub(value):
            self.content.walk(value,path,False)
            self.counts['raw_stubs_inspected']+=1
            _,hit=self.decoded(bytes.fromhex(value['raw_sha256']))
            if hit:self.counts['decoded_marker_fields']+=1
            if 'source_field' in value:self.string(value['source_field'],path+('source_field',),'',False)
            return value
        if binary_stub(value):
            self.content.walk(value,path,False)
            self.counts['binary_stubs_unchanged']+=1
            _,hit=self.decoded(bytes.fromhex(value['sha256']))
            if hit:self.counts['decoded_marker_fields']+=1
            return value
        if isinstance(value,str):return self.string(value,path,str(path[-1]) if path else '',repair)
        if isinstance(value,list):
            output=[self.walk(item,path+('[]',),repair) for item in value]
            return output if repair else value
        if isinstance(value,dict):
            output={};metadata=[]
            for key,item in value.items():
                key=str(key);fieldpath=path+(key,)
                if key in self.safe_keys:fixedkey=key
                else:
                    prior=sum(self.markers.values());fixedkey=self.string(key,path+('dictionary_key',),'',repair)
                    if fixedkey==key and sum(self.markers.values())==prior:self.safe_keys.add(key)
                if not isinstance(fixedkey,str):raise ValueError('Unsafe encoded dictionary key; refusing ambiguous rename')
                if fixedkey in output:raise ValueError('Scrubbed dictionary key collision')
                encoding=str(value.get(key+'_encoding',value.get('body_encoding',value.get('encoding','')))).lower()
                if raw_key(key,item,encoding,path):
                    self.counts['raw_fields']+=1;self.fields['.'.join(fieldpath)]+=1
                    text_preview=(isinstance(item,str) and 'hex' not in key.lower() and
                                  'hex' not in encoding and
                                  (key.lower().endswith('_text') or key.lower() in {'raw','wire_data','packet'} or
                                   key.lower() not in _RAW_KEYS))
                    try:data,recovered=decode_raw(item,self.legacy_digits,text_preview)
                    except ValueError:
                        if 'hex' in key.lower() or 'hex' in encoding:raise
                        data,recovered=decode_raw(item,self.legacy_digits,True)
                    self.counts['legacy_hex_recovered']+=int(recovered);self.decoded(data)
                    if repair:metadata.append({'source_field':fixedkey,**self.descriptor(data)})
                    else:output[key]=item
                    continue
                if isinstance(item,str):output[fixedkey]=self.string(item,fieldpath,key+' '+encoding,repair)
                else:output[fixedkey]=self.walk(item,fieldpath,repair)
            if repair and metadata:
                existing=output.get('raw_metadata',[])
                if not isinstance(existing,list) or not all(raw_stub(stub) for stub in existing):raise ValueError('Invalid existing raw metadata')
                output['raw_metadata']=existing+metadata
            return output if repair else value
        if isinstance(value,(int,float)) and not isinstance(value,bool) and self.policy.search(str(value)):
            self.counts['plain_numeric_markers']+=1
            return self.policy.scrub_text(str(value)) if repair else value
        return value

    def evidence(self):return {'counts':dict(self.counts),'marker_hits':dict(self.markers),'raw_fields':dict(self.fields),'content_safety':self.content.evidence()}

    def assert_clean(self):
        self.content.assert_clean()
        forbidden=('raw_fields','plain_marker_fields','decoded_marker_fields','embedded_encoded_marker_fields','plain_numeric_markers')
        if any(self.counts[k] for k in forbidden):raise AssertionError('Public raw/decoded marker gate failed; counts only')
        return self.evidence()


def public_dump(value,policy):
    """Normal JSON; scanners see digests and redaction labels literally."""
    return json.dumps(value,ensure_ascii=True,separators=(',',':'),sort_keys=True)
