# JWT test fixtures

REAL NATS JWT v2 tokens generated with the official Go `nats-io/jwt` v2.9.1
library (same library `nsc` uses). These are **throwaway test identities** —
the seeds in this directory are committed deliberately so tests and CI can
sign nonces; never reuse them anywhere else.

Chain:

- `operator.jwt` / `operator.pub` — operator `TESTOP` (trust anchor)
- `acctone.jwt` / `acctone.pub` — account `ACCTONE`, signed by the operator
- `accttwo.jwt` / `accttwo.pub` — account `ACCTTWO`, signed by the operator
- `alice.jwt` / `alice.seed` / `alice.creds` — user in `ACCTONE`,
  pub/sub permissions limited to `foo.>` and `_INBOX.>`
- `bob.jwt` / `bob.seed` / `bob.creds` — **bearer** user in `ACCTTWO`,
  unrestricted (no nonce signature required)

Regenerate with the small Go program pattern used originally:

```go
okp, _ := nkeys.CreateOperator()
oc := jwt.NewOperatorClaims(opub); oc.Name = "TESTOP"; ojwt, _ := oc.Encode(okp)
akp, _ := nkeys.CreateAccount()
ac := jwt.NewAccountClaims(apub); ac.Name = "ACCTONE"; ajwt, _ := ac.Encode(okp)
ukp, _ := nkeys.CreateUser()
uc := jwt.NewUserClaims(upub); uc.Issuer = apub
uc.Pub.Allow.Add("foo.>", "_INBOX.>"); uc.Sub.Allow.Add("foo.>", "_INBOX.>")
ujwt, _ := uc.Encode(akp)
```

Used by `tests/jwt_auth.rs`, `src/jwt.rs` unit tests, and
`tests/compat/nats_py_jwt.py` (nats-py `.creds` auth).
