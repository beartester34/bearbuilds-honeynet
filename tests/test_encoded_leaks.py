"""Offline regression tests for raw-byte allowlisting and decoded leaks."""
import base64
import hashlib
import json
import re
import unittest
from typing import Any
from tools.encoded_leaks import MarkerPolicy
from tools.public_raw import PublicRawPolicy, public_dump, raw_key

class EncodedLeakTests(unittest.TestCase):
    def setUp(self):
        self.marker='203.0.113.42'
        self.port='47'+'89'
        variants=[self.marker,'203%2e0%2e113%2e42','42.113.0.203.in-addr.arpa','3405803818']
        self.policy=MarkerPolicy([('fixture','|'.join(re.escape(s) for s in variants),'OPERATOR_IP'),('port',self.port,'ADMIN_PORT')])

    def repair(self,value) -> Any:return PublicRawPolicy(self.policy).walk(value,repair=True)
    def clean(self,value):
        scan=PublicRawPolicy(self.policy);scan.walk(value);scan.assert_clean();return scan
    def stub(self,data):
        fixed=self.policy.scrub_text(data.decode('utf-8','surrogateescape')).encode('utf-8','surrogateescape')
        return {'raw_sha256':hashlib.sha256(fixed).hexdigest(),'raw_len':len(fixed)}

    def test_all_reviewed_hex_keys_removed(self):
        for parent,key in [('event','raw_data'),('event','first_bytes_hex'),('request','raw_hex_prefix')]:
            data=('Host: '+self.marker+':3306\r\n').encode();record={parent:{key:data.hex(),'parsed':'unchanged'}}
            with self.assertRaises(AssertionError):self.clean(record)
            result=self.repair(record);self.assertNotIn(key,result[parent])
            self.assertEqual(result[parent]['raw_metadata'],[{'source_field':key,**self.stub(data)}])
            self.assertEqual(result[parent]['parsed'],'unchanged');self.clean(result)

    def test_byte_text_preview_removed_and_numeric_length_stays(self):
        value={'event':{'first_bytes_hex':'4142','first_bytes_text':'AB','bytes_captured':2}}
        result=self.repair(value)
        self.assertNotIn('first_bytes_text',result['event'])
        self.assertEqual(len(result['event']['raw_metadata']),2)
        self.assertEqual(result['event']['bytes_captured'],2)
        self.assertNotIn('first_bytes_hex',result['event']);self.clean(result)

    def test_benign_hex_also_removed(self):
        result=self.repair({'raw_hex':b'benign'.hex()})
        self.assertNotIn('raw_hex',result);self.assertEqual(result['raw_metadata'][0]['raw_len'],6)

    def test_multiple_raw_keys_have_separate_descriptors(self):
        result=self.repair({'raw_data':'4142','first_bytes_hex':'4344'})
        self.assertEqual(len(result['raw_metadata']),2);self.clean(result)

    def test_unknown_hex_key_fails_gate(self):
        with self.assertRaises(AssertionError):self.clean({'novel_hex_field':'4142'})
        self.clean(self.repair({'novel_hex_field':'4142'}))

    def test_raw_byte_list(self):
        result=self.repair({'raw_bytes':[65,66,67]});self.clean(result)
        self.assertEqual(result['raw_metadata'][0]['raw_sha256'],hashlib.sha256(b'ABC').hexdigest())

    def test_base64_marker_becomes_scrubbed_hash(self):
        data=('Host: '+self.marker).encode();value={'body':base64.b64encode(data).decode(),'body_encoding':'base64'}
        with self.assertRaises(AssertionError):self.clean(value)
        result=self.repair(value);self.assertEqual(result['body'],self.stub(data));self.clean(result)
        self.assertNotEqual(result['body']['raw_sha256'],hashlib.sha256(data).hexdigest())

    def test_benign_base64_unchanged(self):
        text=b'<?php shell_exec("curl http://example.invalid/test"); ?>'
        value={'request':{'body':base64.b64encode(text).decode(),'body_encoding':'base64'}}
        self.assertEqual(self.repair(value),value);self.clean(value)

    def test_binary_redaction_unchanged(self):
        value={'body':{'redacted':'binary_payload','sha256':'a'*64,'size':31,'magic':'TAR'}}
        self.assertEqual(self.repair(value),value);self.clean(value)

    def test_unpadded_urlsafe_base64(self):
        data=(self.marker+'??').encode();value={'body_b64':base64.urlsafe_b64encode(data).decode().rstrip('=')}
        self.assertEqual(self.repair(value)['body_b64'],self.stub(data));self.clean(self.repair(value))

    def test_double_encoded_marker(self):
        data=self.marker.encode().hex().encode();value={'body':base64.b64encode(data).decode()}
        with self.assertRaises(AssertionError):self.clean(value)
        result=self.repair(value);self.clean(result)
        expected=hashlib.sha256(b'OPERATOR_IP'.hex().encode()).hexdigest()
        self.assertEqual(result['body']['raw_sha256'],expected)

    def test_embedded_base64_marker(self):
        data='run('+base64.b64encode(self.marker.encode()).decode()+')'
        with self.assertRaises(AssertionError):self.clean({'command':data})
        self.clean(self.repair({'command':data}))

    def test_encoded_json_marker(self):
        data=json.dumps({'unusual':self.marker.encode().hex()}).encode()
        value={'body':base64.b64encode(data).decode()}
        with self.assertRaises(AssertionError):self.clean(value)
        self.clean(self.repair(value))

    def test_non_utf8_byte_preservation(self):
        data=b'\xff\x00'+self.marker.encode()+b'\x80\xfe'
        result=self.repair({'raw_hex':data.hex()})
        self.assertEqual(result['raw_metadata'][0]['raw_sha256'],self.stub(data)['raw_sha256'])

    def test_hex_whitespace_case_and_prefix(self):
        data=self.marker.encode();hexvalue='0x '+' '.join(data.hex().upper()[i:i+2] for i in range(0,len(data)*2,2))
        self.assertEqual(self.repair({'raw_hex':hexvalue})['raw_metadata'][0]['raw_sha256'],self.stub(data)['raw_sha256'])

    def test_previous_literal_hex_placeholder(self):
        result=self.repair({'raw_data':'41ADMIN_PORT42'})
        expected=hashlib.sha256(bytes.fromhex('41'+self.port+'42')).hexdigest()
        self.assertEqual(result['raw_metadata'][0]['raw_sha256'],expected)

    def test_malformed_raw_hex_fails_closed(self):
        with self.assertRaises(ValueError):self.repair({'raw_hex':'xyz!'})

    def test_ordinary_code_urls_unchanged(self):
        text='<?php shell_exec("curl http://example.invalid/test"); ?>'
        value={'event':{'command':text},'request':{'body':text}}
        self.assertEqual(self.repair(value),value);self.clean(value)

    def test_plain_endpoint_variants(self):
        for text in [self.marker+':3306','203%2e0%2e113%2e42','42.113.0.203.in-addr.arpa','3405803818']:
            with self.assertRaises(AssertionError):self.clean({'path':text})
            self.clean(self.repair({'path':text}))

    def test_digest_is_not_decoded_or_altered(self):
        value={'sha256':'a'*64,'size':64};self.assertEqual(self.repair(value),value);self.clean(value)

    def test_digest_digit_coincidence_normal_json(self):
        value={'body':{'raw_sha256':'a'*20+self.port+'b'*40,'raw_len':16}}
        wire=public_dump(value,self.policy);self.assertIn(self.port,wire)
        self.assertEqual(json.loads(wire),value);self.clean(value)

    def test_idempotent(self):
        value=self.repair({'raw_hex':self.marker.encode().hex()})
        self.assertEqual(self.repair(value),value)

    def test_digest_dictionary_cannot_hide_raw_fields(self):
        with self.assertRaises(AssertionError):self.clean({'sha256':{'raw_hex':'4142'}})

    def test_binary_stub_with_extra_raw_field_is_not_exempt(self):
        value={'redacted':'binary_payload','sha256':'a'*64,'size':4,'magic':'TAR','raw_hex':'4142'}
        with self.assertRaises(AssertionError):self.clean(value)

    def test_encoded_member_name_is_rejected(self):
        key=base64.b64encode(self.marker.encode()).decode()
        with self.assertRaises(AssertionError):self.clean({key:'benign'})
        with self.assertRaises(ValueError):self.repair({key:'benign'})

    def test_deep_wrapped_marker_fails_closed(self):
        wire='wrapper('+base64.b64encode(self.marker.encode()).decode()+')'
        for _ in range(13):wire=base64.b64encode(wire.encode()).decode()
        with self.assertRaises((AssertionError,ValueError)):self.clean({'body':wire})

    def test_mixed_plain_and_encoded_markers(self):
        wire=self.marker+' '+base64.b64encode(self.marker.encode()).decode()
        result=self.repair({'body':wire});self.clean(result)
        self.assertIsInstance(result['body'],dict)

    def test_valid_metadata_length_is_not_an_operator_port(self):
        value={'raw_metadata':[{'source_field':'raw_data','raw_sha256':'a'*64,'raw_len':int(self.port)}]}
        self.clean(value);self.assertEqual(self.repair(value),value)

    def test_benign_base64_spelling_coincidence_is_lossless(self):
        wire='ABCD'+self.port+'EFGH';value={'body':wire,'body_encoding':'base64'}
        self.assertEqual(base64.b64encode(base64.b64decode(wire)).decode(),wire)
        self.assertEqual(self.repair(value),value);self.clean(value)
        serialized=public_dump(value,self.policy)
        self.assertIn(self.port,serialized);self.assertEqual(json.loads(serialized),value)

    def test_checksum_label_cannot_hide_decoded_endpoint(self):
        wire=self.marker.encode().hex().ljust(64,'0')
        with self.assertRaises(AssertionError):self.clean({'sha256':wire})
        self.clean(self.repair({'sha256':wire}))

if __name__=='__main__':unittest.main()
