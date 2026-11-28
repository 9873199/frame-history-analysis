"""Independent synthetic-frame checks, to run only against the frozen product."""
import copy,json,unittest
from hyperframe.frame import DataFrame,GoAwayFrame,HeadersFrame,RstStreamFrame
from hyperframe.history import FrameRecord,RequestInfo,ReplayPolicy,ConnectionHistoryAnalyzer,analyze_connection_history

def headers(stream,end=False):
    f=HeadersFrame(stream,data=b'\x82');f.flags.add('END_HEADERS')
    if end:f.flags.add('END_STREAM')
    return f.serialize()
def goaway(last):return GoAwayFrame(0,last_stream_id=last,error_code=0).serialize()
def reset(stream,code):return RstStreamFrame(stream,error_code=code).serialize()
def rec(direction,data,connection='A',**kw):return FrameRecord(direction,data,connection_id=connection,**kw)
def request(stream=3,connection='A',body=True,method='GET'):return RequestInfo(stream,method=method,body_replayable=body,connection_id=connection)
def result(records,requests=None,policy=None):return analyze_connection_history(records,requests or [request()],policy=policy)
def req(report,connection='A',stream=3):return next(r for r in report.requests if r.connection_id==connection and r.stream_id==stream)

class Contract(unittest.TestCase):
    def test_peer_goaway_excludes_larger_client_stream(self):
        r=req(result([rec('client',headers(3)),rec('server',goaway(1))]));self.assertEqual(r.outcome.value,'not_processed');self.assertTrue(r.replay.allowed)
    def test_opposite_goaway_does_not_decide_client_request(self):
        r=req(result([rec('client',headers(3)+goaway(0))]));self.assertNotEqual(r.outcome.value,'not_processed')
    def test_tightened_bound_uses_last_lower_value(self):
        r=req(result([rec('client',headers(3)),rec('server',goaway(7)+goaway(1))]));self.assertEqual(r.outcome.value,'not_processed')
    def test_increasing_bound_is_not_clean_proof(self):
        r=req(result([rec('client',headers(3)),rec('server',goaway(1)+goaway(7))]));self.assertEqual(r.outcome.value,'insufficient_evidence')
    def test_refused_before_response_proves_not_processed(self):
        r=req(result([rec('client',headers(3)),rec('server',reset(3,7))]));self.assertEqual(r.outcome.value,'not_processed')
    def test_cancel_before_response_does_not_prove_not_processed(self):
        r=req(result([rec('client',headers(3)),rec('server',reset(3,8))]));self.assertNotEqual(r.outcome.value,'not_processed')
    def test_response_has_independent_outcome(self):
        r=req(result([rec('client',headers(3)),rec('server',headers(3,True))]));self.assertEqual(r.outcome.value,'response_received')
    def test_observed_response_is_preserved_and_not_replayed(self):
        r=req(result([rec('client',headers(3)),rec('server',headers(3)+goaway(1))]));self.assertEqual(r.outcome.value,'response_received');self.assertFalse(r.replay.allowed)
    def test_unreplayable_body_blocks_resend(self):
        r=req(result([rec('client',headers(3)),rec('server',goaway(1))],[request(body=False)]));self.assertFalse(r.replay.allowed)
    def test_caller_idempotence_does_not_relabel_execution(self):
        policy=ReplayPolicy(idempotent_methods=frozenset(['POST']),retry_unknown_idempotent=True)
        r=req(result([rec('client',headers(3))],[request(method='POST')],policy));self.assertEqual(r.outcome.value,'unknown');self.assertNotEqual(r.outcome.value,'not_processed')
    def test_goaway_does_not_leak_across_connections(self):
        records=[rec('client',headers(3),'A'),rec('server',goaway(1),'A'),rec('client',headers(3),'B')]
        report=result(records,[request(connection='A'),request(connection='B')]);self.assertEqual(req(report,'A').outcome.value,'not_processed');self.assertNotEqual(req(report,'B').outcome.value,'not_processed')
    def test_gap_before_proof_stays_uncertain(self):
        r=req(result([rec('client',headers(3)),rec('server',goaway(1),gap_before=True)]));self.assertEqual(r.outcome.value,'insufficient_evidence')
    def test_chunking_keeps_outcome_and_evidence(self):
        client=headers(3);server=goaway(7)+goaway(1);whole=result([rec('client',client),rec('server',server)]).to_dict()
        for size in [1,2,7,9,13]:
            chunks=[rec('client',client[i:i+size]) for i in range(0,len(client),size)]+[rec('server',server[i:i+size]) for i in range(0,len(server),size)]
            self.assertEqual(result(chunks).to_dict(),whole)
    def test_mutating_input_after_return_does_not_alter_result(self):
        data=bytearray(headers(3));report=result([rec('client',data),rec('server',goaway(1))]);before=report.to_json();data[:]=b'x'*len(data);self.assertEqual(report.to_json(),before)
    def test_analyzer_reuse_does_not_keep_old_boundary(self):
        analyzer=ConnectionHistoryAnalyzer();analyzer.analyze([rec('client',headers(3)),rec('server',goaway(1))],[request()]);r=req(analyzer.analyze([rec('client',headers(3))],[request()]));self.assertNotEqual(r.outcome.value,'not_processed')
    def test_output_serializes_without_input_references(self):
        r=result([rec('client',headers(3)),rec('server',goaway(1))]);self.assertEqual(json.loads(r.to_json()),r.to_dict())

if __name__=='__main__':unittest.main(verbosity=2)
