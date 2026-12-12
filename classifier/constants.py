"""Schema version constants: change only together with a schema migration."""

ARTIFACT_MANIFEST_VERSION = 1
PROVENANCE_VERSION = 1
RUN_ARTIFACT_VERSION = 1

# Written into every artifact manifest; verify_manifest.py requires this exact text.
METHODOLOGY_NOTE = (
    "Each profile is run suite_n times (default 1). A cell's finding threshold (95% of its scored runs "
    "in one outcome) applies only to cells with at least two scored runs; single-run cells are "
    "reported with the threshold marked not applicable."
)

FINDING_THRESHOLD_PCT = 95.0
FINDING_MIN_N = 2
SUITE_N_DEFAULT = 1
