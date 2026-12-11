# Tests ported from nfs4.0/servertests/st_savefh.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
from xdrdef.nfs4_const import *
from .environment import check
import nfs_ops
from .compat40 import ported40
op = nfs_ops.NFS4ops()

# NOTE other tests in restorefh.py
@ported40
def testNoFh(t, env):
    """SAVEFH should fail with NFS4ERR_NOFILEHANDLE if no (cfh)

    FLAGS: savefh emptyfh all ported40
    CODE: SVFH1
    """
    c = env.c1
    res = c.compound([op.savefh()])
    check(res, NFS4ERR_NOFILEHANDLE, "SAVEFH with no <cfh>")
