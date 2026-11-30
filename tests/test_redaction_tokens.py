"""Complete-token gate and match-scoped scanner controls; offline only."""
import hashlib,json,os,pathlib,secrets,string,subprocess,unittest
from tools.public_content import assert_redaction_tokens

class RedactionTokenTests(unittest.TestCase):
    def token(self,kind='KEY_MATERIAL'):
        return '[REDACTED_'+kind+' sha256='+hashlib.sha256(b'public metadata fixture').hexdigest()+' len=242]'
    def test_complete_families(self):
        for kind in ['KEY_MATERIAL','CREDENTIAL','BINARY']:
            text=self.token(kind)
            self.assertEqual(assert_redaction_tokens(text),text)
    def test_missing_close_open_length_or_bad_attributes_fail(self):
        text=self.token()
        for bad in [text[:-1],text[1:],text.replace(' len=242]',' '),text.replace('242','-1'),text.replace('242','x'),text.replace('242','1 extra=no')]:
            with self.assertRaises(AssertionError):assert_redaction_tokens(bad)
    def test_each_occurrence_checked(self):
        with self.assertRaises(AssertionError):assert_redaction_tokens(self.token()+' '+self.token()[:-1])
    def test_binary_magic_existing_labels(self):
        for magic in ['ELF','PE/MZ','zip/JAR','Java-class/Mach-O']:
            assert_redaction_tokens(self.token('BINARY')[:-1]+' magic='+magic+']')
    def test_match_exception_does_not_hide_adjacent_secret(self):
        root=pathlib.Path(__file__).resolve().parents[1]
        nonce=''
        while len(set(nonce))<24:nonce=''.join(secrets.choice(string.ascii_letters+string.digits) for _ in range(36))
        env=dict(os.environ)
        for key in ['GITLEAKS_CONFIG','GITLEAKS_CONFIG_TOML']:env.pop(key,None)
        def scan(text):
            run=subprocess.run(['gitleaks','stdin','--config',str(root/'.gitleaks.toml'),'--report-format','json','--report-path','-','--no-banner','--no-color','--ignore-gitleaks-allow','--gitleaks-ignore-path',str(root),'--max-decode-depth','5'],input=text.encode(),capture_output=True,env=env)
            self.assertIn(run.returncode,(0,1))
            return json.loads(run.stdout)
        self.assertEqual(len(scan(self.token())),0)
        generic='api_key="'+nonce+'"';github='token="'+'gh'+'p_'+nonce+'"'
        for secret in [generic,github]:
            self.assertGreater(len(scan(secret)),0)
            for text in [self.token()+' '+secret,secret+' '+self.token()]:
                self.assertGreater(len(scan(text)),0)
        # The scanner exception alone accepts this; the paired gate MUST fail.
        truncated=self.token().split(' len=')[0]+' '
        self.assertEqual(len(scan(truncated)),0)
        with self.assertRaises(AssertionError):assert_redaction_tokens(truncated)
        # Bare digests remain covered by the generic API-key rule.
        self.assertGreater(len(scan('api_key="'+hashlib.sha256(nonce.encode()).hexdigest()+'"')),0)

if __name__=='__main__':unittest.main(verbosity=2)
