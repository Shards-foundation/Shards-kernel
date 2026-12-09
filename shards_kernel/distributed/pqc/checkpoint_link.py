import hashlib
import json

import rfc8785

from .checkpoint_authority import verify_authority_checkpoint
from .checkpoint_v3 import reject_duplicates, reject_number

LINK_DOMAIN = b"SHARDS-CHECKPOINT-LINK-V3\x00"


def verify_and_link(raw, trusted_pair, **policy):
    # Verification must succeed before generating a link.
    verify_authority_checkpoint(raw, trusted_pair, **policy)

    envelope = json.loads(
        raw,
        object_pairs_hook=reject_duplicates,
        parse_constant=reject_number,
        parse_float=reject_number,
    )

    canonical = rfc8785.dumps(envelope)

    return "sha384:" + hashlib.sha384(
        LINK_DOMAIN + canonical
    ).hexdigest()
