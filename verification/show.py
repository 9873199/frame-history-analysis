import unittest
from contract_checks_r2 import Contract

checks=[
 ('test_peer_goaway_excludes_larger_client_stream','GOAWAY boundary'),
 ('test_opposite_goaway_does_not_decide_client_request','Opposite direction'),
 ('test_tightened_bound_uses_last_lower_value','Lower closing boundary'),
 ('test_increasing_bound_is_not_clean_proof','Contradictory boundary'),
 ('test_refused_before_response_proves_not_processed','Explicit stream refusal'),
 ('test_cancel_before_response_does_not_prove_not_processed','Cancelled stream'),
 ('test_response_has_independent_outcome','Observed response'),
 ('test_observed_response_is_preserved_and_not_replayed','Response / boundary conflict'),
 ('test_unreplayable_body_blocks_resend','Body cannot be replayed'),
 ('test_caller_idempotence_does_not_relabel_execution','Policy / evidence separation'),
 ('test_goaway_does_not_leak_across_connections','Separate connections'),
 ('test_gap_before_proof_stays_uncertain','Missing captured bytes'),
 ('test_chunking_keeps_outcome_and_evidence','Different chunk sizes'),
 ('test_mutating_input_after_return_does_not_alter_result','Mutable input isolation'),
 ('test_analyzer_reuse_does_not_keep_old_boundary','Repeated queries'),
 ('test_output_serializes_without_input_references','JSON output'),
]
print('HTTP/2 connection history')
print('Local frame logs; no traffic is sent.\n')
passed=0
rows=[]
for name,label in checks:
    r=unittest.TestResult();Contract(name).run(r);ok=r.wasSuccessful();passed+=int(ok)
    rows.append(("PASS  " if ok else "FAIL  ")+label)
for i in range(0,len(rows),2):
    print(rows[i].ljust(43)+(rows[i+1] if i+1<len(rows) else ''),flush=True)
print('\nPassed:',passed,' Failed:',len(checks)-passed)
raise SystemExit(0 if passed==len(checks) else 1)
