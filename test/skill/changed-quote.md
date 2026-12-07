### G1

Guest mode example (no `--kit`). It uses opaque `PeerId` equality
(`peerIdEq`) and proves two `P1` role-policy laws: validators are exempt
from mild penalties (`p1ValidatorExempt`), while bootstrap peers are
penalized (`p1BootstrapPenalized`). It cites `PeerPolicy::grant`,
`PeerPolicy::applies` and `AllPeers::process_penalty`.

File: examples/skill/g1-policy.lang

```lang
-- G1: guest mode, opaque PeerId equality, and role penalty exemption (P1).
-- Cites PeerPolicy::grant (row 5), PeerPolicy::applies (row 6), and
-- AllPeers::process_penalty (row 7).
def samePeer : PeerId -> PeerId -> Sum Unit Unit := peerIdEq

def validatorPolicy : PeerPolicy := policyOfBasis basisBootstrap

def bootstrapPolicy : PeerPolicy := policyOfBasis basisBootstrap

def p1ValidatorExempt : Path (Sum Unit Unit) (policyApplies validatorPolicy penMild) (inr unit) :=
  refl

def p1BootstrapPenalized : Path (Sum Unit Unit) (policyApplies bootstrapPolicy penMild) (inl unit) :=
  refl

def validatorApplies : Sum Unit Unit := policyApplies validatorPolicy penMild

def bootstrapApplies : Sum Unit Unit := policyApplies bootstrapPolicy penMild
```

`build/langc check examples/skill/g1-policy.lang` gives:

```text
ok
```

The exit code is 0.

`build/langc eval examples/skill/g1-policy.lang validatorApplies` gives:

```text
inr unit
```

The exit code is 0.

`build/langc eval examples/skill/g1-policy.lang bootstrapApplies` gives:

```text
inl unit
```

The exit code is 0.
