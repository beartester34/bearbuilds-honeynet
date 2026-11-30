"""Offline safety regressions; fixtures are assembled in memory only."""
import base64
import hashlib
import json
import unittest
from tools.public_content import inspect_text,repair_text,ContentPolicy
from tools.public_raw import PublicRawPolicy,raw_key,public_dump
from tools.encoded_leaks import MarkerPolicy

class ContentSafetyTests(unittest.TestCase):
    def setUp(self):self.policy=MarkerPolicy([('fixture','fixture-private-host','OPERATOR_IP')])
    def signatures(self):
        pe=bytearray(128);pe[:2]=b'MZ';pe[60:64]=(64).to_bytes(4,'little');pe[64:68]=b'PE\x00\x00'
        return [bytes(pe),b'\x7fELF'+b'\x01\x01'+b'\x00'*64,
                bytes.fromhex('feedface')+b'\x00'*40,bytes.fromhex('cefaedfe')+b'\x00'*40,
                bytes.fromhex('feedfacf')+b'\x00'*40,bytes.fromhex('cffaedfe')+b'\x00'*40,
                bytes.fromhex('cafebabe')+b'\x00'*40,bytes.fromhex('bebafeca')+b'\x00'*40,
                bytes.fromhex('cafebabf')+b'\x00'*40,bytes.fromhex('bfbafeca')+b'\x00'*40,
                b'PK\x03\x04'+b'\x00'*64,b'PK\x05\x06'+b'\x00'*64,b'PK\x07\x08'+b'\x00'*64,
                b'\x1f\x8b\x08'+b'\x00'*64,b'7z\xbc\xaf\x27\x1c'+b'\x00'*64,
                b'Rar!\x1a\x07'+b'\x00'*64,b'MSCF'+b'\x00'*64,
                b'\x00'*257+b'ustar'+b'\x00'*250]
    def test_all_signatures_all_encodings_every_field(self):
        for data in self.signatures():
            encodings=[data.hex(),'0x'+data.hex(),''.join('\\x'+format(b,'02x') for b in data),
                       base64.b64encode(data).decode(),base64.urlsafe_b64encode(data).decode().rstrip('=')]
            for encoded in encodings:
                text="set @a = concat('',"+encoded+"); curl http://example.invalid/probe"
                fixed,metadata=repair_text(text)
                self.assertTrue(metadata)
                self.assertTrue(fixed.startswith("set @a = concat('',[REDACTED_BINARY "))
                self.assertTrue(fixed.endswith('); curl http://example.invalid/probe'))
                self.assertEqual(metadata[0]['sha256'],hashlib.sha256(data).hexdigest())
                self.assertEqual(metadata[0]['len'],len(data))
                scan=ContentPolicy();scan.walk({'otherwise_innocent':[text]})
                with self.assertRaises(AssertionError):scan.assert_clean()
    def test_short_runs_have_no_arbitrary_cutoff(self):
        data=b'7z\xbc\xaf\x27\x1c'
        for text in [data.hex(),'0x'+data.hex(),''.join('\\x'+format(b,'02x') for b in data),base64.b64encode(data).decode()]:
            self.assertTrue(inspect_text(text))
        for text in ['2025-11-25T15:32:26.545671Z','a'*20+'47'+'89'+'b'*40]:
            self.assertFalse(inspect_text(text))
    def test_folded_and_nested_base64(self):
        data=b'\x7fELF'+b'\x01'*64;encoded=base64.b64encode(data).decode()
        for text in ['\n'.join(encoded[i:i+16] for i in range(0,len(encoded),16)),
                     base64.b64encode(encoded.encode()).decode()]:
            self.assertTrue(inspect_text(text))
    def test_embedded_folded_pe_after_plain_command_word(self):
        data=self.signatures()[0];encoded=base64.b64encode(data).decode()
        folded='\n'.join(encoded[i:i+32] for i in range(0,len(encoded),32))
        fixed,metadata=repair_text('prefix '+folded+' suffix')
        self.assertTrue(metadata);self.assertTrue(fixed.startswith('prefix [REDACTED_BINARY '))
        self.assertTrue(fixed.endswith(' suffix'))
    def test_benign_commands_and_urls_preserved(self):
        text='<?php system("wget http://example.invalid/a; echo hello"); ?>'
        self.assertEqual(repair_text(text),(text,[]))
    def test_all_private_key_header_families_and_truncation(self):
        data=b'available fixture armor bytes only'*8;encoded=base64.b64encode(data).decode()
        for label in ['RSA PRIVATE KEY','PRIVATE KEY','ENCRYPTED PRIVATE KEY','EC PRIVATE KEY','DSA PRIVATE KEY','OPENSSH PRIVATE KEY','PGP PRIVATE KEY BLOCK']:
            header='-----'+'BEGIN '+label+'-----'
            for middle in ['\n','\\n','</div><data>#!/bin/sh\n# harmless\n\nexec ']:
                text='<xml>'+header+middle+encoded+'</xml>'
                fixed,metadata=repair_text(text)
                self.assertEqual(len(metadata),1)
                self.assertEqual(metadata[0]['sha256'],hashlib.sha256(data).hexdigest())
                self.assertTrue(fixed.startswith('<xml>[REDACTED_KEY_MATERIAL '));self.assertTrue(fixed.endswith('</xml>'))
                self.assertFalse(inspect_text(fixed))
    def test_truncated_pgp_armor_with_metadata_and_folding(self):
        label='PGP PRIVATE KEY BLOCK';header='-----'+'BEGIN '+label+'-----'
        data=b'available fixture armor bytes only'*8;encoded=base64.b64encode(data).decode()
        folded='\n'.join(encoded[i:i+64] for i in range(0,len(encoded),64))
        text=header+'\nVersion: fixture\n\n'+folded+'<end>'
        fixed,metadata=repair_text(text)
        self.assertEqual(metadata[0]['sha256'],hashlib.sha256(data).hexdigest())
        self.assertTrue(fixed.endswith(']<end>'));self.assertNotIn(encoded[:64],fixed)
    def test_complete_key_and_header_only(self):
        label='OPENSSH PRIVATE KEY';header='-----'+'BEGIN '+label+'-----';footer='-----'+'END '+label+'-----'
        for text in [header,header+'\nQUJDRA==\n'+footer]:
            fixed,metadata=repair_text(text);self.assertTrue(metadata);self.assertNotIn(header,fixed)
    def test_raw_preview_roles_and_parsed_exceptions(self):
        for key in ['raw','first_bytes_text','packet_preview_text','wire_text','captured_text','raw_bytes','initial_bytes_text','packet_dump']:
            record={'event':{key:'AB\u00ff\x00'}}
            scan=PublicRawPolicy(self.policy);scan.walk(record)
            with self.assertRaises(AssertionError):scan.assert_clean()
            fixed=PublicRawPolicy(self.policy).walk(record,repair=True)
            self.assertNotIn(key,fixed['event']);stub=fixed['event']['raw_metadata'][0]
            self.assertEqual(stub['raw_sha256'],hashlib.sha256(b'AB\xff\x00').hexdigest());self.assertEqual(stub['raw_len'],4)
        parsed={'request':{'raw_target':'/api?q=1','raw_argv':['INFO'],'headers':{'raw':'parsed header'},'method':'GET','path':'/','body':'parsed text','user_agent':'fixture'},'event':{'bytes_captured':7}}
        self.assertEqual(PublicRawPolicy(self.policy).walk(parsed,repair=True),parsed)
    def test_existing_metadata_merges_and_scrubbed_hash(self):
        data='fixture-private-host';prior={'source_field':'raw_hex','raw_sha256':'a'*64,'raw_len':2}
        fixed=PublicRawPolicy(self.policy).walk({'raw':data,'raw_metadata':[prior]},repair=True)
        self.assertEqual(fixed['raw_metadata'][0],prior)
        self.assertEqual(fixed['raw_metadata'][1]['raw_sha256'],hashlib.sha256(b'OPERATOR_IP').hexdigest())
    def test_public_dump_is_normal_json_not_evasion(self):
        value={'sha256':'a'*20+'47'+'89'+'b'*40,'password':'OPERATOR_SECRET'}
        self.assertEqual(public_dump(value,self.policy),json.dumps(value,ensure_ascii=True,separators=(',',':'),sort_keys=True))
        self.assertIn('OPERATOR_SECRET',public_dump(value,self.policy))

if __name__=='__main__':unittest.main()
