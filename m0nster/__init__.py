"""M0NSTER - the evidence cage for AI bug hunting on Claude Code.

Author: Nipun Dilshan Senevirathne
License: AGPL-3.0-or-later

The model may be as clever, hungry and confident as it likes. It is never the
thing that decides whether a finding is real: scope, evidence and verdicts are
decided by code it does not get a vote in.
"""

__version__ = "2.0.0"
__author__ = "Nipun Dilshan Senevirathne"
__codename__ = "Autopilot"

BANNER = r"""
 __  __  ___  _   _ ____ _____ _____ ____
|  \/  |/ _ \| \ | / ___|_   _| ____|  _ \
| |\/| | | | |  \| \___ \ | | |  _| | |_) |
| |  | | |_| | |\  |___) || | | |___|  _ <
|_|  |_|\___/|_| \_|____/ |_| |_____|_| \_\
   evidence-caged AI bug hunting  ·  v{v}
   by Nipun Dilshan Senevirathne
""".format(v=__version__)
