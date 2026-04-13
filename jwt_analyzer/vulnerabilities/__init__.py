from .alg_none import check_alg_none
from .weak_secret import check_weak_secret
from .alg_confusion import check_alg_confusion
from .claims import check_claims
from .header_injection import check_header_injection

ALL_CHECKS = [
    check_alg_none,
    check_weak_secret,
    check_alg_confusion,
    check_claims,
    check_header_injection,
]
