# Tests ported from nfs4.0/servertests/st_fslocations.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
from xdrdef.nfs4_const import *
from nfs4lib import list2bitmap
from .environment import check
import nfs_ops
from .compat40 import ported40
op = nfs_ops.NFS4ops()

@ported40
def testReference(t, env):
    """FSLOCATION test of referral node

    This assumes option --usespecial was set to point to correct path

    FLAGS: fslocations ported40
    CODE: FSLOC1
    """
    c = env.c1
    path = env.opts.usespecial
    ops = [op.putrootfh(), op.getfh()]
    for comp in path:
        ops += [op.lookup(comp), op.getfh()]
    res = c.compound(ops)
    check(res, NFS4ERR_MOVED, "GETFH of path indicated by --usespecial")
    locs = c.do_getattr(FATTR4_FS_LOCATIONS, path)
    print("After NFS4ERR_MOVED, GETATTR(fs_locations) = %s" % locs)

@ported40
def testReference2(t, env):
    """FSLOCATION test of referral node

    This assumes option --usespecial was set to point to correct path

    FLAGS: fslocations ported40
    CODE: FSLOC2
    """
    c = env.c1
    path = env.opts.usespecial
    locs = c.do_getattr(FATTR4_FS_LOCATIONS, path)
    print("After NFS4ERR_MOVED, GETATTR(fs_locations) = %s" % locs)

@ported40
def testReference3(t, env):
    """FSLOCATION test of referral node

    This assumes option --usespecial was set to point to correct path

    FLAGS: fslocations ported40
    CODE: FSLOC3
    """
    c = env.c1
    path = env.opts.usespecial
    locs = c.do_getattr(FATTR4_FS_LOCATIONS, c.homedir)
    print("After NFS4ERR_MOVED, GETATTR(fs_locations) = %s" % locs)

@ported40
def testAttr1a(t, env):
    """GETATTR with attributes should return _MOVED

    FLAGS: fslocations ported40
    CODE: FSLOC4a
    """
    c = env.c1
    path = env.opts.usespecial
    attrlist = [FATTR4_SIZE, FATTR4_FILEHANDLE, FATTR4_FSID]
    ops = c.use_obj(path)
    ops += [c.getattr(attrlist)]
    res = c.compound(ops)
    check(res, NFS4ERR_MOVED, "GETATTR w/o FSLOC or RDATTR_ERROR")

@ported40
def testAttr1b(t, env):
    """READDIR with attributes should return _MOVED

    FLAGS: fslocations ported40
    CODE: FSLOC4b
    """
    c = env.c1
    c.init_connection()
    path = env.opts.usespecial[:-1]
    attrlist = [FATTR4_SIZE, FATTR4_FILEHANDLE, FATTR4_FSID]
    ops = c.use_obj(path)
    ops += [op.readdir(0, b'', 4096, 4096, list2bitmap(attrlist))]
    res = c.compound(ops)
    check(res, NFS4ERR_MOVED, "READDIR w/o FSLOC or RDATTR_ERROR")

@ported40
def testAttr2a(t, env):
    """GETATTR with no FSLOC but with RDATTR_ERROR should return _MOVED

    FLAGS: fslocations ported40
    CODE: FSLOC5a
    """
    c = env.c1
    path = env.opts.usespecial
    attrlist = [FATTR4_SIZE, FATTR4_FILEHANDLE, FATTR4_RDATTR_ERROR, FATTR4_FSID]
    ops = c.use_obj(path)
    ops += [c.getattr(attrlist)]
    res = c.compound(ops)
    check(res, NFS4ERR_MOVED, "GETATTR w/o FSLOC but with RDATTR_ERROR")

@ported40
def testAttr2b(t, env):
    """READDIR with no FSLOC but with RDATTR_ERROR should put _MOVED in
    _RDATTR_ERROR and return what it can

    FLAGS: fslocations ported40
    CODE: FSLOC5b
    """
    c = env.c1
    c.init_connection()
    path = env.opts.usespecial[:-1]
    attrlist = [FATTR4_SIZE, FATTR4_FILEHANDLE, FATTR4_RDATTR_ERROR, FATTR4_FSID]
    entries = c.do_readdir(path, attr_request=attrlist)
    # pynfs takes the strictest reading of the attribute counts below.  RFC
    # 8881 section 11.4 says other attributes SHOULD NOT be made available.
    moved = [e for e in entries if e.attrdict.get(FATTR4_RDATTR_ERROR) == NFS4ERR_MOVED]
    print("RDATTR==MOVED for:", [e.name for e in moved])
    for e in moved:
        if len(e.attrdict) != 2:
            print(e.attrdict)
            t.fail("Expected 2 attrs returned for file %s, got %i" % (e.name, len(e.attrdict)))

@ported40
def testAttr3a(t, env):
    """GETATTR with restricted attrs but no FSLOC should return _MOVED

    FLAGS: fslocations ported40
    CODE: FSLOC6a
    """
    c = env.c1
    path = env.opts.usespecial
    attrlist = [FATTR4_RDATTR_ERROR, FATTR4_FSID, FATTR4_MOUNTED_ON_FILEID]
    ops = c.use_obj(path)
    ops += [c.getattr(attrlist)]
    res = c.compound(ops)
    # The 4.0 original expects NFS4_OK here.  RFC 8881 section 11.4.1 says
    # GETATTR returns NFS4ERR_MOVED on an absent file system unless
    # fs_locations, fs_locations_info, or fs_status is requested.  RFC 7530
    # section 8.3.1 says the same for fs_locations.
    check(res, NFS4ERR_MOVED, "GETATTR w/o FSLOC but only restricted attrs")

@ported40
def testAttr3b(t, env):
    """READDIR with restricted attrs but no FSLOC should work

    FLAGS: fslocations ported40
    CODE: FSLOC6b
    """
    c = env.c1
    c.init_connection()
    path = env.opts.usespecial[:-1]
    attrlist = [FATTR4_RDATTR_ERROR, FATTR4_FSID, FATTR4_MOUNTED_ON_FILEID]
    entries = c.do_readdir(path, attr_request=attrlist)
    moved = [e for e in entries if e.name == env.opts.usespecial[-1]]
    if not moved:
        t.fail("READDIR did not return %s" % env.opts.usespecial[-1])
    moved = moved[0]
    # pynfs takes the strictest reading of the attribute count.  RFC 8881
    # section 11.4 says other attributes SHOULD NOT be made available.
    if len(moved.attrdict) != 3:
        print(moved.attrdict)
        t.fail("Expected 3 attrs returned for file %s, got %i" % (moved.name, len(moved.attrdict)))

@ported40
def testAttr4a(t, env):
    """GETATTR with FSLOC and RDATTR_ERROR should return what can

    FLAGS: fslocations ported40
    CODE: FSLOC7a
    """
    c = env.c1
    path = env.opts.usespecial
    attrlist = [FATTR4_SIZE, FATTR4_FILEHANDLE, FATTR4_RDATTR_ERROR, FATTR4_FSID, FATTR4_FS_LOCATIONS]
    d = c.do_getattrdict(path, attrlist)
    print(d)
    # pynfs takes the strictest reading of the attribute count.  RFC 8881
    # section 11.4 says other attributes SHOULD NOT be made available.
    if len(d) != 3:
        t.fail("Expected 3 attrs returned, got %i" % len(d))

@ported40
def testAttr4b(t, env):
    """READDIR with FSLOC and RDATTR_ERROR should not put _MOVED in
    _RDATTR_ERROR and return what it can

    FLAGS: fslocations ported40
    CODE: FSLOC7b
    """
    c = env.c1
    c.init_connection()
    path = env.opts.usespecial[:-1]
    attrlist = [FATTR4_SIZE, FATTR4_FILEHANDLE, FATTR4_RDATTR_ERROR, FATTR4_FSID, FATTR4_FS_LOCATIONS]
    entries = c.do_readdir(path, attr_request=attrlist)
    # The 4.0 original looks for entries with rdattr_error set to
    # NFS4ERR_MOVED, but RFC 8881 section 11.4.2 says that when fs_locations
    # is requested no NFS4ERR_MOVED is returned, even if rdattr_error is
    # requested.  So check that no entry has it, and check the absent entry.
    moved = [e for e in entries if e.attrdict.get(FATTR4_RDATTR_ERROR) == NFS4ERR_MOVED]
    if moved:
        t.fail("RDATTR==MOVED for %s although FS_LOCATIONS was requested" %
               [e.name for e in moved])
    absent = [e for e in entries if e.name == env.opts.usespecial[-1]]
    if not absent:
        t.fail("READDIR did not return %s" % env.opts.usespecial[-1])
    absent = absent[0]
    # pynfs takes the strictest reading of the attribute count.  RFC 8881
    # section 11.4 says other attributes SHOULD NOT be made available.
    if len(absent.attrdict) != 3:
        print(absent.attrdict)
        t.fail("Expected 3 attrs returned for file %s, got %i" % (absent.name, len(absent.attrdict)))

@ported40
def testAttr5a(t, env):
    """GETATTR with FSLOC but no RDATTR_ERROR should return what can

    FLAGS: fslocations ported40
    CODE: FSLOC8a
    """
    c = env.c1
    path = env.opts.usespecial
    attrlist = [FATTR4_SIZE, FATTR4_FILEHANDLE, FATTR4_FSID, FATTR4_FS_LOCATIONS]
    d = c.do_getattrdict(path, attrlist)
    print(d)
    # pynfs takes the strictest reading of the attribute count.  RFC 8881
    # section 11.4 says other attributes SHOULD NOT be made available.
    if len(d) != 2:
        t.fail("Expected 2 attrs returned, got %i" % len(d))

@ported40
def testAttr5b(t, env):
    """READDIR with FSLOC but no RDATTR_ERROR should put _MOVED in
    _RDATTR_ERROR and return what it can

    FLAGS: fslocations ported40
    CODE: FSLOC8b
    """
    c = env.c1
    c.init_connection()
    path = env.opts.usespecial[:-1]
    attrlist = [FATTR4_SIZE, FATTR4_FILEHANDLE, FATTR4_FSID, FATTR4_FS_LOCATIONS]
    entries = c.do_readdir(path, attr_request=attrlist)
    moved = [e for e in entries if e.name == env.opts.usespecial[-1]]
    if not moved:
        t.fail("READDIR did not return %s" % env.opts.usespecial[-1])
    moved = moved[0]
    # pynfs takes the strictest reading of the attribute count.  RFC 8881
    # section 11.4 says other attributes SHOULD NOT be made available.
    if len(moved.attrdict) != 2:
        print(moved.attrdict)
        t.fail("Expected 2 attrs returned for file %s, got %i" % (moved.name, len(moved.attrdict)))
