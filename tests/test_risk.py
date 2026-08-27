from app.audio import AudioFeatures
from app.risk import Context, fuse_risk


def feat(q=0.9, usable=True):
    return AudioFeatures(3,0.05,0.08,1800,300,0.12,3500,1200,160,0.12,0.7,2.0,12,0,q,usable)


def test_high_impact_requires_step_up_even_when_voice_looks_safe():
    r=fuse_risk(feat(),Context(transaction_amount=20_000_000,new_beneficiary=True,privileged_action=True),0.05,0.95,"test")
    assert r.overall_risk>=60
    assert r.classification in {"HIGH","CRITICAL"}


def test_uncertain_audio_with_sensitive_context_is_not_allowed():
    r=fuse_risk(feat(q=0.1,usable=False),Context(transaction_amount=5_000_000,new_beneficiary=True),None,None,"NO_LEARNED_MODEL")
    assert r.overall_risk>=60


def test_low_context_and_low_spoof_can_continue():
    r=fuse_risk(feat(),Context(),0.03,0.95,"test")
    assert r.classification in {"LOW","ELEVATED"}
