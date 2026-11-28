from contract_checks_r2 import *
r=result([rec('client',headers(3)),rec('server',goaway(1),gap_before=True)])
print(json.dumps(r.to_dict(),indent=2))
