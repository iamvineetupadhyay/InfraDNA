"""Generate synthetic snapshots in an isolated demo directory."""

import os
from pathlib import Path

from test_inventory import sample

from infradna.store import save

os.environ["INFRADNA_HOME"] = str(Path.cwd() / ".demo")
for version, port in [("v1", 8080), ("v2", 8081)]:
    s = sample(version, port)
    s.host_id = "demo"
    s.assets = {k.replace("local:", "demo:", 1): a for k, a in s.assets.items()}
    for e in s.relationships:
        e.source_id = e.source_id.replace("local:", "demo:", 1)
        e.target_id = e.target_id.replace("local:", "demo:", 1)
    save(s)
    print(s.snapshot_id)
