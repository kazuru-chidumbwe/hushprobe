"""HushProbe: does a failed security step inside a library reach the application that called it?

The command-line tool (``hushprobe`` or ``python3 -m hushprobe``) runs suites of fault cases against
library drivers, classifies each run with the caller-boundary oracle (``classifier/observability.py``),
and explains, replays, reports and cross-checks the results.
"""

__version__ = "1.0.0"
