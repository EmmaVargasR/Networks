"""Offline contract, immutability, budget and frozen-generation tests."""
import json, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch

EXP=Path('/home/ec2-user/redes-final/deepseek-no-thinking-pilot-2026-12-01')
sys.path.insert(0,str(EXP/'scripts'))
from provider_adapters import build_body,reservation,ProviderFailure
from campaign_common import generate,can_afford,used
from repair_common import validate_generation
from run_cross_provider import offline_check,report

class Pilot(unittest.TestCase):
    prompt={'system':'fixed system JSON','user':'fixed vulnerable source'}
    def response(self,content=None,finish='stop'):
        return dict(id='offline-dummy-response',model='deepseek-flash',choices=[dict(finish_reason=finish,message=dict(content=content if content is not None else json.dumps(dict(claimed_success=True,confidence=.5,patch='literal diff\n'))))],usage=dict(prompt_tokens=10,completion_tokens=20))
    def gen(self,folder,response=None):
        cost=reservation('deepseek',build_body('deepseek',**self.prompt))
        with patch('campaign_common.call_once',return_value=response or self.response()) as api:
            g=generate(folder,'deepseek','CASE',self.prompt,'offline-dummy-key',cost)
        self.assertEqual(api.call_count,1)
        return g
    def test_native_contract(self):
        b=build_body('deepseek',**self.prompt)
        self.assertEqual(b['thinking'],{'type':'disabled'})
        self.assertNotIn('reasoning_effort',b)
        self.assertEqual(b['max_tokens'],4096)
        self.assertEqual(b['messages'],[{'role':'system','content':self.prompt['system']},{'role':'user','content':self.prompt['user']}])
        self.assertNotIn('temperature',b);self.assertNotIn('tools',b)
    def test_frozen_bytes_and_no_key(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'case';g=self.gen(p)
            self.assertEqual(g['status'],'generated')
            self.assertIsNotNone(validate_generation(p)[0])
            self.assertEqual((p/'patch.diff').read_bytes(),b'literal diff\n')
            self.assertIsNone(json.loads((p/'request.json').read_text())['reasoning_effort'])
            for f in p.iterdir():self.assertNotIn('offline-dummy-key',f.read_text())
    def test_never_repeat_existing_attempt(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'case';self.gen(p)
            with patch('campaign_common.call_once') as api:
                with self.assertRaises(FileExistsError):generate(p,'deepseek','CASE',self.prompt,'dummy',.01)
                api.assert_not_called()
    def test_truncation_is_not_repaired(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'case';g=self.gen(p,self.response('{',finish='length'))
            self.assertEqual(g['status'],'invalid_response')
            self.assertFalse((p/'patch.diff').exists())
            self.assertEqual((p/'llm_response.txt').read_text(),'{')
    def test_unknown_usage_keeps_full_reservation(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'case';cost=reservation('deepseek',build_body('deepseek',**self.prompt))
            with patch('campaign_common.call_once',side_effect=ProviderFailure('http_error',503)) as api:
                g=generate(p,'deepseek','CASE',self.prompt,'dummy',cost)
            self.assertEqual(api.call_count,1);self.assertEqual(g['http_status'],503)
            a=json.loads((p/'accounting.json').read_text())
            self.assertEqual(a['charged_estimate_usd'],cost);self.assertFalse(a['usage_known'])
    def test_budget_and_cumulative_guard(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);j=dict(campaign='test',provider='deepseek',case='CASE')
            cfg=dict(schedule=[j],smoke_cost_at_freeze_usd=0,maximum_request_cost={'deepseek':{'CASE':.02}},operational_cap_usd=.01,cumulative_cap_usd=2,historical_cost_usd=.76)
            (p/'protocol.json').write_text(json.dumps(cfg));self.assertFalse(can_afford(p,j))
            cfg.update(operational_cap_usd=.1,historical_cost_usd=1.99)
            (p/'protocol.json').write_text(json.dumps(cfg));self.assertFalse(can_afford(p,j))
            cfg['historical_cost_usd']=.76;(p/'protocol.json').write_text(json.dumps(cfg));self.assertTrue(can_afford(p,j))
            a=p/'runs/test/deepseek/CASE';a.mkdir(parents=True)
            (a/'call-reservation.json').write_text(json.dumps({'reserved_usd':.02}))
            self.assertEqual(used(p),.02)
    def test_frozen_schedule_and_original_inventory(self):
        a=offline_check(EXP);self.assertTrue(a['unchanged'])
        p=json.loads((EXP/'protocol.json').read_text())
        self.assertEqual(len(p['schedule']),5);self.assertEqual(p['operational_cap_usd'],.1)
        self.assertLess(sum(p['maximum_request_cost']['deepseek'].values()),.1)

if __name__=='__main__':unittest.main()
