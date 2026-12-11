from .st_create_session import create_session
from xdrdef.nfs4_const import *

from .environment import check, fail, unsupported, create_file, open_file, close_file, write_file, read_file
from .environment import open_create_file_op, do_getattrdict
from .environment import checkdict, get_invalid_utf8strings
from .compat40 import ported40
from xdrdef.nfs4_type import open_owner4, openflag4, createhow4, open_claim4
from xdrdef.nfs4_type import creatverfattr, fattr4, stateid4, locker4, lock_owner4
from xdrdef.nfs4_type import open_to_lock_owner4, nfsace4
import nfs_ops
op = nfs_ops.NFS4ops()
import threading
import nfs4lib
import nfs4acl

def expect(res, seqid):
    """Verify that open result has expected stateid.seqid"""
    got = res.resarray[-2].stateid.seqid
    if got != seqid:
        fail("Expected open_stateid.seqid == %i, got %i" % (seqid, got))

def testSupported(t, env):
    """Do a simple OPEN create

    FLAGS: open all
    CODE: OPEN1
    """
    sess1 = env.c1.new_client_session(env.testname(t))
    res = create_file(sess1, env.testname(t))
    check(res)
    # See 8.1.3.1 of draft-10:
    # the server MUST provide an "seqid" value starting at one...
    expect(res, seqid=1)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    # STUB - need to check  open_res.delegation.delegation_type
    # see draft-10 line 19445
    # QUESTION - what does "If the server supports the new _WANT_ flags" mean?
    #    will the server return INVAL? NOTSUPP? or just silently ignore?

    res = close_file(sess1, fh, stateid=stateid)
    check(res)

def testServerStateSeqid(t, env):
    """Do multiple OPENs of a file, check that server bumps stateid.seqid

    FLAGS: open all
    CODE: OPEN2
    """
    name = env.testname(t)
    sess1 = env.c1.new_client_session(name)
    owner = b"owner_%s" % name
    path = sess1.c.homedir + [name]
    res = create_file(sess1, owner, path, access=OPEN4_SHARE_ACCESS_WRITE)
    check(res)
    expect(res, seqid=1)
    res = open_file(sess1, owner, path, access=OPEN4_SHARE_ACCESS_READ)
    check(res)
    expect(res, seqid=2)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    # STUB - need to check no delegation return

    res = close_file(sess1, fh, stateid=stateid)
    check(res)

def testReadWrite(t, env):
    """Do a simple READ and WRITE

    FLAGS: open all
    CODE: OPEN30
    """
    sess1 = env.c1.new_client_session(env.testname(t))
    owner = open_owner4(0, b"My Open Owner")
    res = create_file(sess1, env.testname(t))
    check(res)
    expect(res, seqid=1)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid
    stateid.seqid = 0
    data = b"write test data"
    res = write_file(sess1, fh, data, 5, stateid)
    check(res)
    res = read_file(sess1, fh, 0, 1000, stateid)
    check(res)
    if not res.eof:
        fail("EOF not set on read")
    desired = b"\0"*5 + data
    if res.data != desired:
        fail("Expected %r, got %r" % (desired, res.data))

    res = close_file(sess1, fh, stateid=stateid)
    check(res)

def testAnonReadWrite(t, env):
    """Do a simple READ and WRITE using anonymous stateid

    FLAGS: open all
    CODE: OPEN31
    """
    sess1 = env.c1.new_client_session(env.testname(t))
    owner = open_owner4(0, b"My Open Owner")
    res = create_file(sess1, env.testname(t))
    check(res)
    expect(res, seqid=1)
    fh = res.resarray[-1].object
    data = b"write test data"
    stateid = res.resarray[-2].stateid
    res = close_file(sess1, fh, stateid=stateid)
    check(res)
    res = write_file(sess1, fh, data, 5, nfs4lib.state00)
    check(res)
    res = read_file(sess1, fh, 0, 1000, nfs4lib.state00)
    check(res)
    if not res.eof:
        fail("EOF not set on read")
    desired = b"\0"*5 + data
    if res.data != desired:
        fail("Expected %r, got %r" % (desired, res.data))

def testEXCLUSIVE4AtNameAttribute(t, env):
    """If the file does exist,but the stored verifier does not match,
       then an error of NFS4ERR_EXIST is returned from server.
       rfc5661 18.16.3

    FLAGS: open all
    CODE: OPEN6
    """
    sess1 = env.c1.new_client_session(env.testname(t))

    res = create_file(sess1, env.testname(t), mode=EXCLUSIVE4_1)
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    res = create_file(sess1, env.testname(t), mode=EXCLUSIVE4_1,
                        verifier = b"Justtest")
    check(res, NFS4ERR_EXIST)

    res = close_file(sess1, fh, stateid=stateid)
    check(res)

def testOPENClaimFH(t, env):
    """OPEN file with claim_type is CLAIM_FH

    FLAGS: open all
    CODE: OPEN7
    """
    sess1 = env.c1.new_client_session(env.testname(t))
    res = create_file(sess1, env.testname(t), want_deleg=False)
    check(res)

    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid
    res = close_file(sess1, fh, stateid=stateid)
    check(res)

    claim = open_claim4(CLAIM_FH)
    how = openflag4(OPEN4_NOCREATE)
    oowner = open_owner4(0, b"My Open Owner 2")
    access = OPEN4_SHARE_ACCESS_BOTH|OPEN4_SHARE_ACCESS_WANT_NO_DELEG

    open_op = op.open(0, access, OPEN4_SHARE_DENY_NONE,
                      oowner, how, claim)
    res = sess1.compound([op.putfh(fh), open_op])
    check(res)

    stateid = res.resarray[-1].stateid
    stateid.seqid = 0
    data = b"write test data"
    res = sess1.compound([op.putfh(fh), op.write(stateid, 5, FILE_SYNC4, data)])
    check(res)
    res = sess1.compound([op.putfh(fh), op.read(stateid, 0, 1000)])
    check(res)
    if not res.resarray[-1].eof:
        fail("EOF not set on read")
    desired = b"\0"*5 + data
    if res.resarray[-1].data != desired:
        fail("Expected %r, got %r" % (desired, res.resarray[-1].data))

    res = close_file(sess1, fh, stateid=stateid)
    check(res)

def testCloseWithZeroSeqid(t, env):
    """OPEN followed by CLOSE with stateid.seq = 0

    FLAGS: open all
    CODE: OPEN8
    """
    sess1 = env.c1.new_client_session(env.testname(t))
    res = create_file(sess1, env.testname(t))
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid
    stateid.seqid = 0
    res = close_file(sess1, fh, stateid=stateid)
    check(res)

def testSuppattrExclcreat(t, env):
    """Check that FATTR4_SUPPATTR_EXCLCREAT is supported and valid

    FLAGS: open all
    CODE: OPEN12
    """
    sess = env.c1.new_client_session(env.testname(t))
    res = sess.compound([op.putrootfh(),
                        op.getattr(nfs4lib.list2bitmap([FATTR4_SUPPORTED_ATTRS,
                                                         FATTR4_SUPPATTR_EXCLCREAT]))])
    check(res)
    attrs_info = res.resarray[-1].obj_attributes

    if FATTR4_SUPPORTED_ATTRS not in attrs_info:
        fail("Server did not return FATTR4_SUPPORTED_ATTRS")

    # SUPPATTR_EXCLCREAT is REQUIRED (RFC 8881 Section 5.6), so a server
    # that omits it from supported_attrs is non-compliant, not unsupported
    supported = attrs_info[FATTR4_SUPPORTED_ATTRS]
    if not (supported & (1 << FATTR4_SUPPATTR_EXCLCREAT)):
        fail("REQUIRED attribute FATTR4_SUPPATTR_EXCLCREAT not in "
             "FATTR4_SUPPORTED_ATTRS")

    # If supported, check that it was returned
    if FATTR4_SUPPATTR_EXCLCREAT not in attrs_info:
        fail("FATTR4_SUPPATTR_EXCLCREAT not returned even though it "
             "appears in FATTR4_SUPPORTED_ATTRS")

def testSuppattrExclcreatSubset(t, env):
    """FATTR4_SUPPATTR_EXCLCREAT must be subset of SUPPORTED_ATTRS

    FLAGS: open all
    CODE: OPEN13
    DEPEND: OPEN12
    """
    sess = env.c1.new_client_session(env.testname(t))
    res = sess.compound([op.putrootfh(),
                        op.getattr(nfs4lib.list2bitmap([FATTR4_SUPPORTED_ATTRS,
                                                         FATTR4_SUPPATTR_EXCLCREAT]))])
    check(res)
    attrs_info = res.resarray[-1].obj_attributes

    supported = attrs_info[FATTR4_SUPPORTED_ATTRS]
    excl_supported = attrs_info[FATTR4_SUPPATTR_EXCLCREAT]

    # SUPPATTR_EXCLCREAT must be a subset of SUPPORTED_ATTRS
    # i.e., every bit set in excl_supported must also be set in supported
    invalid = excl_supported & ~supported
    if invalid != 0:
        fail("FATTR4_SUPPATTR_EXCLCREAT contains attributes not in "
             "FATTR4_SUPPORTED_ATTRS:\n"
             "  Invalid attributes: %s" % nfs4lib.attr_bitmap_to_str(invalid))

def testACLSupported(t, env):
    """Check that server supports FATTR4_ACL attribute

    FLAGS: open acl all
    CODE: OPEN8a
    """
    sess = env.c1.new_client_session(env.testname(t))
    res = sess.compound([op.putrootfh(),
                        op.getattr(nfs4lib.list2bitmap([FATTR4_SUPPORTED_ATTRS]))])
    check(res)
    attrs_info = res.resarray[-1].obj_attributes
    if FATTR4_SUPPORTED_ATTRS not in attrs_info:
        fail("Server did not return FATTR4_SUPPORTED_ATTRS")
    supported = attrs_info[FATTR4_SUPPORTED_ATTRS]
    if not (supported & (1 << FATTR4_ACL)):
        unsupported("Server does not support FATTR4_ACL attribute")

def testACLExclusiveSupported(t, env):
    """Check that server supports setting ACL during EXCLUSIVE4_1 create

    FLAGS: open acl all
    CODE: OPEN8b
    """
    sess = env.c1.new_client_session(env.testname(t))
    res = sess.compound([op.putrootfh(),
                        op.getattr(nfs4lib.list2bitmap([FATTR4_SUPPATTR_EXCLCREAT]))])
    check(res)
    attrs_info = res.resarray[-1].obj_attributes
    if FATTR4_SUPPATTR_EXCLCREAT not in attrs_info:
        fail("REQUIRED attribute FATTR4_SUPPATTR_EXCLCREAT not returned")
    excl_supported = attrs_info[FATTR4_SUPPATTR_EXCLCREAT]
    if not (excl_supported & (1 << FATTR4_ACL)):
        unsupported("Server does not support setting FATTR4_ACL during "
                    "EXCLUSIVE4_1 create")

def testOpenCreateWithACLExclusive(t, env):
    """OPEN with EXCLUSIVE4_1 CREATE setting NFSv4 ACL attribute

    FLAGS: open acl all
    CODE: OPEN11
    DEPEND: OPEN8b
    """
    sess = env.c1.new_client_session(env.testname(t))
    acl = nfs4acl.make_test_acl()

    # Create file with ACL attribute using EXCLUSIVE4_1 mode
    # EXCLUSIVE4_1 allows attributes to be set atomically with create
    # Don't set MODE with ACL - let the ACL determine permissions
    attrs = {FATTR4_ACL: acl}
    res = create_file(sess, env.testname(t), attrs=attrs, mode=EXCLUSIVE4_1)
    check(res)
    expect(res, seqid=1)

    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    # Verify the ACL was set correctly by reading it back
    attrs_dict = do_getattrdict(sess, fh, [FATTR4_ACL])
    if FATTR4_ACL not in attrs_dict:
        fail("ACL attribute not returned after OPEN with CREATE")

    try:
        nfs4acl.verify_acl(attrs_dict[FATTR4_ACL], acl)
    except AssertionError as e:
        fail(str(e))

    res = close_file(sess, fh, stateid=stateid)
    check(res)

def testOpenCreateModeWithACL(t, env):
    """OPEN(create) setting both MODE and ACL under every create mode

    Per RFC 8881 Section 6.4.1.3, when both MODE and ACL are set together,
    both are processed, but the final mode is derived from the ACL and may
    differ from the requested MODE. Each create mode is exercised with a
    MODE the ACL widens and with one more restrictive than the ACL grants.

    FLAGS: open acl all
    CODE: OPEN14
    DEPEND: OPEN8a OPEN8b
    """
    sess = env.c1.new_client_session(env.testname(t))
    acl = nfs4acl.make_test_acl()

    cases = [
        (UNCHECKED4, b"unchecked"),
        (GUARDED4, b"guarded"),
        (EXCLUSIVE4_1, b"exclusive"),
    ]
    for mode in (0o640, 0o600, 0o400):
        for createmode, label in cases:
            name = env.testname(t) + b"_%o_%s" % (mode, label)
            attrs = {FATTR4_MODE: mode, FATTR4_ACL: acl}
            res = create_file(sess, name, attrs=attrs, mode=createmode)
            check(res)
            expect(res, seqid=1)

            fh = res.resarray[-1].object
            stateid = res.resarray[-2].stateid

            # Check which attributes were actually set by examining the
            # reply bitmask
            attrset = nfs4lib.bitmap2list(res.resarray[-2].attrset)
            if FATTR4_MODE not in attrset:
                fail("MODE not in attrset, but MODE 0%o was requested (%s)"
                     % (mode, label))
            if FATTR4_ACL not in attrset:
                fail("ACL not in attrset, but ACL was requested (%s)" % label)

            # Verify ACL was set correctly and the mode derived from it
            attrs_dict = do_getattrdict(sess, fh, [FATTR4_ACL, FATTR4_MODE])
            try:
                nfs4acl.verify_mode_and_acl(
                    attrs_dict, acl,
                    "%s CREATE with MODE 0%o" % (label.decode(), mode))
            except AssertionError as e:
                fail(str(e))

            res = close_file(sess, fh, stateid=stateid)
            check(res)

#
# Tests for OPEN CREATE with MODE and ACL per RFC 8881 Section 6.4.3
#

def testOpenCreateModeDerivation(t, env):
    """OPEN CREATE with MODE should derive ACL from mode

    Per RFC 8881 Section 6.4.3: If just mode is given, the mode MUST be
    applied to the inherited/created ACL per Section 6.4.1.1. Test with
    UNCHECKED4, GUARDED4, and EXCLUSIVE4_1.

    FLAGS: open acl all
    CODE: OPEN38
    DEPEND: OPEN8a OPEN8b
    """
    from nfs4acl import acl2mode_rfc8881

    sess = env.c1.new_client_session(env.testname(t))

    # Test with UNCHECKED4
    mode = 0o640
    attrs = {FATTR4_MODE: mode}
    name1 = env.testname(t) + b"_unchecked"
    res = create_file(sess, name1, attrs=attrs, mode=UNCHECKED4)
    check(res)
    fh1 = res.resarray[-1].object
    stateid1 = res.resarray[-2].stateid

    attrs_dict = do_getattrdict(sess, fh1, [FATTR4_MODE, FATTR4_ACL])
    result_mode = attrs_dict[FATTR4_MODE] & 0o777
    if result_mode != mode:
        fail("UNCHECKED4: mode (0%o) doesn't match requested (0%o)" %
             (result_mode, mode))

    acl_derived_mode = acl2mode_rfc8881(attrs_dict[FATTR4_ACL])
    if result_mode != acl_derived_mode:
        fail("UNCHECKED4: mode (0%o) doesn't match ACL derivation (0%o)" %
             (result_mode, acl_derived_mode))

    res = close_file(sess, fh1, stateid=stateid1)
    check(res)

    # Test with GUARDED4
    mode = 0o750
    attrs = {FATTR4_MODE: mode}
    name2 = env.testname(t) + b"_guarded"
    res = create_file(sess, name2, attrs=attrs, mode=GUARDED4)
    check(res)
    fh2 = res.resarray[-1].object
    stateid2 = res.resarray[-2].stateid

    attrs_dict = do_getattrdict(sess, fh2, [FATTR4_MODE, FATTR4_ACL])
    result_mode = attrs_dict[FATTR4_MODE] & 0o777
    if result_mode != mode:
        fail("GUARDED4: mode (0%o) doesn't match requested (0%o)" %
             (result_mode, mode))

    acl_derived_mode = acl2mode_rfc8881(attrs_dict[FATTR4_ACL])
    if result_mode != acl_derived_mode:
        fail("GUARDED4: mode (0%o) doesn't match ACL derivation (0%o)" %
             (result_mode, acl_derived_mode))

    res = close_file(sess, fh2, stateid=stateid2)
    check(res)

    # Test with EXCLUSIVE4_1
    mode = 0o755
    attrs = {FATTR4_MODE: mode}
    name3 = env.testname(t) + b"_exclusive"
    res = create_file(sess, name3, attrs=attrs, mode=EXCLUSIVE4_1)
    check(res)
    fh3 = res.resarray[-1].object
    stateid3 = res.resarray[-2].stateid

    attrs_dict = do_getattrdict(sess, fh3, [FATTR4_MODE, FATTR4_ACL])
    result_mode = attrs_dict[FATTR4_MODE] & 0o777
    if result_mode != mode:
        fail("EXCLUSIVE4_1: mode (0%o) doesn't match requested (0%o)" %
             (result_mode, mode))

    acl_derived_mode = acl2mode_rfc8881(attrs_dict[FATTR4_ACL])
    if result_mode != acl_derived_mode:
        fail("EXCLUSIVE4_1: mode (0%o) doesn't match ACL derivation (0%o)" %
             (result_mode, acl_derived_mode))

    res = close_file(sess, fh3, stateid=stateid3)
    check(res)

def testOpenCreateACLDerivation(t, env):
    """OPEN CREATE with ACL should derive mode from ACL

    Per RFC 8881 Section 6.4.3: If just ACL is given, inheritance SHOULD NOT
    take place, ACL should be set as given, and mode modified per Section 6.4.1.2.

    FLAGS: open acl all
    CODE: OPEN39
    DEPEND: OPEN8a OPEN8b
    """
    from nfs4acl import acl2mode_rfc8881

    sess = env.c1.new_client_session(env.testname(t))

    # Test with UNCHECKED4
    acl = [
        nfsace4(ACE4_ACCESS_ALLOWED_ACE_TYPE, 0,
                ACE4_READ_DATA | ACE4_WRITE_DATA | ACE4_APPEND_DATA,
                b"OWNER@"),
        nfsace4(ACE4_ACCESS_ALLOWED_ACE_TYPE, 0,
                ACE4_READ_DATA,
                b"GROUP@")
    ]
    attrs = {FATTR4_ACL: acl}
    name1 = env.testname(t) + b"_unchecked"
    res = create_file(sess, name1, attrs=attrs, mode=UNCHECKED4)
    check(res)
    fh1 = res.resarray[-1].object
    stateid1 = res.resarray[-2].stateid

    attrs_dict = do_getattrdict(sess, fh1, [FATTR4_MODE, FATTR4_ACL])
    result_mode = attrs_dict[FATTR4_MODE] & 0o777
    expected_mode = acl2mode_rfc8881(acl)

    if result_mode != expected_mode:
        fail("UNCHECKED4: mode (0%o) doesn't match ACL derivation (0%o)" %
             (result_mode, expected_mode))

    res = close_file(sess, fh1, stateid=stateid1)
    check(res)

    # Test with GUARDED4
    acl = [
        nfsace4(ACE4_ACCESS_ALLOWED_ACE_TYPE, 0,
                ACE4_READ_DATA | ACE4_EXECUTE,
                b"OWNER@")
    ]
    attrs = {FATTR4_ACL: acl}
    name2 = env.testname(t) + b"_guarded"
    res = create_file(sess, name2, attrs=attrs, mode=GUARDED4)
    check(res)
    fh2 = res.resarray[-1].object
    stateid2 = res.resarray[-2].stateid

    attrs_dict = do_getattrdict(sess, fh2, [FATTR4_MODE, FATTR4_ACL])
    result_mode = attrs_dict[FATTR4_MODE] & 0o777
    expected_mode = acl2mode_rfc8881(acl)

    if result_mode != expected_mode:
        fail("GUARDED4: mode (0%o) doesn't match ACL derivation (0%o)" %
             (result_mode, expected_mode))

    res = close_file(sess, fh2, stateid=stateid2)
    check(res)

    # Test with EXCLUSIVE4_1
    acl = [
        nfsace4(ACE4_ACCESS_ALLOWED_ACE_TYPE, 0,
                ACE4_READ_DATA | ACE4_WRITE_DATA | ACE4_APPEND_DATA | ACE4_EXECUTE,
                b"OWNER@"),
        nfsace4(ACE4_ACCESS_ALLOWED_ACE_TYPE, 0,
                ACE4_READ_DATA | ACE4_EXECUTE,
                b"GROUP@"),
        nfsace4(ACE4_ACCESS_ALLOWED_ACE_TYPE, 0,
                ACE4_READ_DATA,
                b"EVERYONE@")
    ]
    attrs = {FATTR4_ACL: acl}
    name3 = env.testname(t) + b"_exclusive"
    res = create_file(sess, name3, attrs=attrs, mode=EXCLUSIVE4_1)
    check(res)
    fh3 = res.resarray[-1].object
    stateid3 = res.resarray[-2].stateid

    attrs_dict = do_getattrdict(sess, fh3, [FATTR4_MODE, FATTR4_ACL])
    result_mode = attrs_dict[FATTR4_MODE] & 0o777
    expected_mode = acl2mode_rfc8881(acl)

    if result_mode != expected_mode:
        fail("EXCLUSIVE4_1: mode (0%o) doesn't match ACL derivation (0%o)" %
             (result_mode, expected_mode))

    res = close_file(sess, fh3, stateid=stateid3)
    check(res)

def testOpenCreateModeACLConflict(t, env):
    """OPEN CREATE with both MODE and ACL - ACL should win

    Per RFC 8881 Section 6.4.3: If both mode and ACL are given, both attributes
    will be set per Section 6.4.1.3 (MODE first, then ACL, with ACL modifying
    the final mode).

    FLAGS: open acl all
    CODE: OPEN40
    DEPEND: OPEN8a OPEN8b
    """
    from nfs4acl import acl2mode_rfc8881

    sess = env.c1.new_client_session(env.testname(t))

    # Test with UNCHECKED4: ACL would derive to 0754, request MODE 0640
    acl = [
        nfsace4(ACE4_ACCESS_ALLOWED_ACE_TYPE, 0,
                ACE4_READ_DATA | ACE4_WRITE_DATA | ACE4_APPEND_DATA | ACE4_EXECUTE,
                b"OWNER@"),
        nfsace4(ACE4_ACCESS_ALLOWED_ACE_TYPE, 0,
                ACE4_READ_DATA | ACE4_EXECUTE,
                b"GROUP@"),
        nfsace4(ACE4_ACCESS_ALLOWED_ACE_TYPE, 0,
                ACE4_READ_DATA,
                b"EVERYONE@")
    ]
    mode = 0o640
    attrs = {FATTR4_MODE: mode, FATTR4_ACL: acl}
    name1 = env.testname(t) + b"_unchecked"
    res = create_file(sess, name1, attrs=attrs, mode=UNCHECKED4)
    check(res)
    fh1 = res.resarray[-1].object
    stateid1 = res.resarray[-2].stateid

    attrs_dict = do_getattrdict(sess, fh1, [FATTR4_MODE, FATTR4_ACL])
    result_mode = attrs_dict[FATTR4_MODE] & 0o777
    expected_mode = acl2mode_rfc8881(acl)

    if result_mode != expected_mode:
        fail("UNCHECKED4: mode (0%o) doesn't match ACL derivation (0%o). "
             "Per Section 6.4.3, should follow Section 6.4.1.3 (ACL wins)" %
             (result_mode, expected_mode))

    res = close_file(sess, fh1, stateid=stateid1)
    check(res)

    # Test with GUARDED4
    acl = [
        nfsace4(ACE4_ACCESS_ALLOWED_ACE_TYPE, 0,
                ACE4_READ_DATA | ACE4_WRITE_DATA | ACE4_APPEND_DATA,
                b"OWNER@")
    ]
    mode = 0o755
    attrs = {FATTR4_MODE: mode, FATTR4_ACL: acl}
    name2 = env.testname(t) + b"_guarded"
    res = create_file(sess, name2, attrs=attrs, mode=GUARDED4)
    check(res)
    fh2 = res.resarray[-1].object
    stateid2 = res.resarray[-2].stateid

    attrs_dict = do_getattrdict(sess, fh2, [FATTR4_MODE, FATTR4_ACL])
    result_mode = attrs_dict[FATTR4_MODE] & 0o777
    expected_mode = acl2mode_rfc8881(acl)

    if result_mode != expected_mode:
        fail("GUARDED4: mode (0%o) doesn't match ACL derivation (0%o). "
             "Per Section 6.4.3, should follow Section 6.4.1.3" %
             (result_mode, expected_mode))

    res = close_file(sess, fh2, stateid=stateid2)
    check(res)

    # Test with EXCLUSIVE4_1
    acl = [
        nfsace4(ACE4_ACCESS_ALLOWED_ACE_TYPE, 0,
                ACE4_EXECUTE,
                b"OWNER@")
    ]
    mode = 0o644
    attrs = {FATTR4_MODE: mode, FATTR4_ACL: acl}
    name3 = env.testname(t) + b"_exclusive"
    res = create_file(sess, name3, attrs=attrs, mode=EXCLUSIVE4_1)
    check(res)
    fh3 = res.resarray[-1].object
    stateid3 = res.resarray[-2].stateid

    attrs_dict = do_getattrdict(sess, fh3, [FATTR4_MODE, FATTR4_ACL])
    result_mode = attrs_dict[FATTR4_MODE] & 0o777
    expected_mode = acl2mode_rfc8881(acl)

    if result_mode != expected_mode:
        fail("EXCLUSIVE4_1: mode (0%o) doesn't match ACL derivation (0%o). "
             "Per Section 6.4.3, should follow Section 6.4.1.3" %
             (result_mode, expected_mode))

    res = close_file(sess, fh3, stateid=stateid3)
    check(res)

#
# Tests ported from nfs4.0/servertests/st_open.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.  A 4.0 code that this file already uses gets the
# suffix -40.  OPEN30 and OPEN31 are not ported: they test the OPEN
# seqid, which "is not used in NFSv4.1" and which "the server MUST
# ignore" (RFC 8881 section 18.16.3).
#

def get_bitnumattr_dict():
    """The 4.0 nfs4lib.get_bitnumattr_dict(): attribute names by number"""
    return nfs4lib.bitnum2attr


# Any test that uses create_confirm should depend on this test
@ported40
def testOpen(t, env):
    """OPEN normal file with CREATE and GUARDED flags

    FLAGS: open openconfirm all ported40
    XDEPEND: INIT
    CODE: MKFILE
    """
    c = env.c1
    c.init_connection()
    c.create_confirm(t.word())

@ported40
def testCreateUncheckedFile(t, env):
    """OPEN normal file with create and unchecked flags

    FLAGS: open all ported40
    XDEPEND: INIT
    CODE: OPEN2-40
    """
    c = env.c1
    c.init_connection()

    # Create the file
    orig_attrs = { FATTR4_MODE: 0o644, FATTR4_SIZE: 32 }
    res = c.create_file(t.word(), attrs=orig_attrs,  deny=OPEN4_SHARE_DENY_NONE)
    check(res, msg="Trying to create file %s" % t.word())
    fh, stateid = c.confirm(t.word(), res)
    rcvd_attrs = c.do_getattrdict(fh, orig_attrs.keys())
    checkdict(orig_attrs, rcvd_attrs, get_bitnumattr_dict(),
              "Checking attrs on creation")
    # Create the file again...it should ignore attrs
    attrs = { FATTR4_MODE: 0o600, FATTR4_SIZE: 16 }
    res = c.create_file(t.word(), attrs=attrs,  deny=OPEN4_SHARE_DENY_NONE)
    check(res, msg="Trying to recreate file %s" % t.word())
    fh, stateid = c.confirm(t.word(), res)
    rcvd_attrs = c.do_getattrdict(fh, orig_attrs.keys())
    checkdict(orig_attrs, rcvd_attrs, get_bitnumattr_dict(),
              "Attrs on recreate should be ignored")
    # Create the file again, should truncate size to 0 and ignore other attrs
    attrs = { FATTR4_MODE: 0o600, FATTR4_SIZE: 0 }
    res = c.create_file(t.word(), attrs=attrs,  deny=OPEN4_SHARE_DENY_NONE)
    check(res, msg="Trying to truncate file %s" % t.word())
    fh, stateid = c.confirm(t.word(), res)
    rcvd_attrs = c.do_getattrdict(fh, orig_attrs.keys())
    expect = { FATTR4_MODE: 0o644, FATTR4_SIZE: 0 }
    checkdict(expect, rcvd_attrs, get_bitnumattr_dict(),
              "Attrs on recreate should be ignored, except for size")

@ported40
def testCreatGuardedFile(t, env):
    """OPEN normal file with create and guarded flags

    FLAGS: open all ported40
    XDEPEND: INIT
    CODE: OPEN3
    """
    c = env.c1
    c.init_connection()
    res = c.create_file(t.word(), mode=GUARDED4)
    check(res, msg="Trying to do guarded create of file %s" % t.word())
    c.confirm(t.word(), res)
    # Create the file again, should return an error
    res = c.create_file(t.word(), mode=GUARDED4)
    check(res, NFS4ERR_EXIST,
          "Trying to do guarded recreate of file %s" % t.word())

# FRED - CITI does not return an attr - warn about this?
@ported40
def testCreatExclusiveFile(t, env):
    """OPEN normal file with create and exclusive flags

    FLAGS: open all ported40
    XDEPEND: INIT
    CODE: OPEN4
    """
    c = env.c1
    c.init_connection()
    # Create the file
    res = c.create_file(t.word(), mode=EXCLUSIVE4, verifier=b'12345678', deny=OPEN4_SHARE_DENY_NONE)
    # The 4.0 original also accepts NFS4ERR_NOTSUPP.  OPEN cannot return
    # it in NFSv4.1 (RFC 8881 section 15.2), so the 4.1 port drops it.
    check(res, [NFS4_OK, NFS4ERR_INVAL],
              "Trying to do exclusive create of file %s" % t.word())
    # NFSv4.1: a server with a persistent reply cache or pNFS "MUST
    # return NFS4ERR_INVAL" for EXCLUSIVE4 (RFC 8881 section 18.16.3).
    if res.status == NFS4ERR_INVAL:
        t.fail_support("EXCLUSIVE4 not supported on this session")
    fh, stateid = c.confirm(t.word(), res)
    # Create the file again, should return an error
    res = c.create_file(t.word(), mode=EXCLUSIVE4, verifier=b'87654321', deny=OPEN4_SHARE_DENY_NONE)
    check(res, NFS4ERR_EXIST,
          "Trying to do exclusive recreate of file %s" % t.word())
    # Create with same verifier should return same object
    res = c.create_file(t.word(), mode=EXCLUSIVE4, verifier=b'12345678', deny=OPEN4_SHARE_DENY_NONE)
    check(res, msg="Trying to do exclusive recreate of file %s" % t.word())
    newfh, stateid = c.confirm(t.word(), res)
    if fh != newfh:
        t.fail("Filehandle changed on duplicate exclusive create")

@ported40
def testOpenFile(t, env):
    """OPEN normal file with nocreate flag

    FLAGS: open openconfirm file all ported40
    XDEPEND: INIT LOOKFILE
    CODE: OPEN5
    """
    c = env.c1
    c.init_connection()
    c.open_confirm(t.word(), env.opts.usefile)

@ported40
def testOpenVaporFile(t, env):
    """OPEN non-existant file with nocreate flag should return NFS4ERR_NOENT

    FLAGS: open all ported40
    XDEPEND: INIT MKDIR
    CODE: OPEN6-40
    """
    c = env.c1
    c.init_connection()
    res = c.create_obj(c.homedir + [t.word()])
    check(res)
    res = c.open_file(t.word(), c.homedir + [t.word(), b'vapor'])
    check(res, NFS4ERR_NOENT,
          "Trying to open nonexistant file %s/vapor" % t.word())


@ported40
def testDir(t, env):
    """OPEN with a directory should return NFS4ERR_ISDIR

    FLAGS: open dir all ported40
    XDEPEND: INIT LOOKDIR
    CODE: OPEN7d
    """
    c = env.c1
    c.init_connection()
    res = c.open_file(t.word(), env.opts.usedir)
    check(res, NFS4ERR_ISDIR, "Trying to OPEN dir")

@ported40
def testLink(t, env):
    """OPEN with a symlink should return NFS4ERR_SYMLINK

    FLAGS: open symlink all ported40
    XDEPEND: INIT LOOKLINK
    CODE: OPEN7a
    """
    c = env.c1
    c.init_connection()
    res = c.open_file(t.word(), env.opts.uselink)
    check(res, NFS4ERR_SYMLINK, "Trying to OPEN symbolic link")

@ported40
def testBlock(t, env):
    """OPEN with a block device should return NFS4ERR_WRONG_TYPE

    FLAGS: open block all ported40
    XDEPEND: INIT LOOKBLK
    CODE: OPEN7b
    """
    c = env.c1
    c.init_connection()
    res = c.open_file(t.word(), env.opts.useblock)
    # NFSv4.1: "If the component is neither of those but not an ordinary
    # file, the error NFS4ERR_WRONG_TYPE is returned" (RFC 8881 section
    # 18.16.4).  NFSv4.0 returned NFS4ERR_SYMLINK.
    check(res, NFS4ERR_WRONG_TYPE, "Trying to OPEN block device")

@ported40
def testChar(t, env):
    """OPEN with a character device should return NFS4ERR_WRONG_TYPE

    FLAGS: open char all ported40
    XDEPEND: INIT LOOKCHAR
    CODE: OPEN7c
    """
    c = env.c1
    c.init_connection()
    res = c.open_file(t.word(), env.opts.usechar)
    # NFSv4.1: "If the component is neither of those but not an ordinary
    # file, the error NFS4ERR_WRONG_TYPE is returned" (RFC 8881 section
    # 18.16.4).  NFSv4.0 returned NFS4ERR_SYMLINK.
    check(res, NFS4ERR_WRONG_TYPE, "Trying to OPEN character device")

@ported40
def testSocket(t, env):
    """OPEN with a socket should return NFS4ERR_WRONG_TYPE

    FLAGS: open socket all ported40
    XDEPEND: INIT LOOKSOCK
    CODE: OPEN7s
    """
    c = env.c1
    c.init_connection()
    res = c.open_file(t.word(), env.opts.usesocket)
    # NFSv4.1: "If the component is neither of those but not an ordinary
    # file, the error NFS4ERR_WRONG_TYPE is returned" (RFC 8881 section
    # 18.16.4).  NFSv4.0 returned NFS4ERR_SYMLINK.
    check(res, NFS4ERR_WRONG_TYPE, "Trying to OPEN socket")

@ported40
def testFifo(t, env):
    """OPEN with a fifo should return NFS4ERR_WRONG_TYPE

    FLAGS: open fifo all ported40
    XDEPEND: INIT LOOKFIFO
    CODE: OPEN7f
    """
    c = env.c1
    c.init_connection()
    res = c.open_file(t.word(), env.opts.usefifo)
    # NFSv4.1: "If the component is neither of those but not an ordinary
    # file, the error NFS4ERR_WRONG_TYPE is returned" (RFC 8881 section
    # 18.16.4).  NFSv4.0 returned NFS4ERR_SYMLINK.
    check(res, NFS4ERR_WRONG_TYPE, "Trying to OPEN fifo")

@ported40
def testNoFh(t, env):
    """OPEN should fail with NFS4ERR_NOFILEHANDLE if no (cfh)

    FLAGS: open emptyfh all ported40
    XDEPEND: INIT
    CODE: OPEN8-40
    """
    c = env.c1
    c.init_connection()
    ops = [c.open(t.word(), t.word())]
    res = c.compound(ops)
    c.advance_seqid(t.word(), res)
    check(res, NFS4ERR_NOFILEHANDLE, "OPEN with no <cfh>")

@ported40
def testZeroLenName(t, env):
    """OPEN with zero length name should return NFS4ERR_INVAL

    FLAGS: open all ported40
    XDEPEND: INIT
    CODE: OPEN10
    """
    c = env.c1
    c.init_connection()
    res = c.create_file(t.word(), c.homedir + [b''])
    check(res, NFS4ERR_INVAL, "OPEN with zero-length name")

@ported40
def testLongName(t, env):
    """OPEN should fail with NFS4ERR_NAMETOOLONG with long filenames

    FLAGS: open longname all ported40
    XDEPEND: INIT
    CODE: OPEN11-40
    """
    c = env.c1
    c.init_connection()
    res = c.create_file(t.word(),  c.homedir + [env.longname])
    check(res, NFS4ERR_NAMETOOLONG, "OPEN with very long name")

@ported40
def testNotDir(t, env):
    """OPEN with cfh not a directory should return NFS4ERR_NOTDIR

    FLAGS: open file all ported40
    XDEPEND: INIT LOOKFILE
    CODE: OPEN12-40
    """
    c = env.c1
    c.init_connection()
    res = c.open_file(t.word(), env.opts.usefile + [b'foo'])
    check(res, NFS4ERR_NOTDIR, "Trying to OPEN with cfh a file")

@ported40
def testInvalidUtf8(t, env):
    """OPEN with bad UTF-8 name strings should return NFS4ERR_INVAL

    FLAGS: open utf8 ganesha ported40
    XDEPEND: MKDIR
    CODE: OPEN13-40
    """
    c = env.c1
    c.init_connection()
    res = c.create_obj(c.homedir + [t.word()])
    check(res)
    for name in get_invalid_utf8strings():
        res = c.create_file(t.word(), c.homedir + [t.word(), name])
        check(res, NFS4ERR_INVAL, "Trying to open file with invalid utf8 "
                                  "name %s/%s" % (t.word(), repr(name)[1:-1]))

@ported40
def testInvalidAttrmask(t, env):
    """OPEN should fail with NFS4ERR_INVAL on invalid attrmask

    Comments: We are using a read-only attribute on OPEN, which
    should return NFS4ERR_INVAL.

    FLAGS: open all ported40
    XDEPEND: INIT
    CODE: OPEN14-40
    """
    c = env.c1
    c.init_connection()
    res = c.create_file(t.word(), attrs={FATTR4_LINK_SUPPORT: TRUE})
    check(res, NFS4ERR_INVAL, "Trying to OPEN with read-only attribute")

@ported40
def testUnsupportedAttributes(t, env):
    """OPEN should fail with NFS4ERR_ATTRNOTSUPP on unsupported attrs

    FLAGS: open all ported40
    XDEPEND: INIT LOOKFILE
    CODE: OPEN15
    """
    c = env.c1
    c.init_connection()
    supported = c.supportedAttrs(env.opts.usefile)
    count = 0
    for attr in env.attr_info:
        if attr.writable and not supported & attr.mask:
            count += 1
            res = c.create_file(t.word(), attrs={attr.bitnum : attr.sample})
            if env.opts.minorversion < 2 and attr.bitnum > FATTR4_FS_CHARSET_CAP:
                # An NFSv4.2 attribute sent with minor version 1.  RFC 8178
                # section 8.2: "When an attribute is used that is not known
                # in the specified minor version, NFS4ERR_INVAL (as opposed
                # to NFS4ERR_ATTRNOTSUPP) should be returned."
                check(res, NFS4ERR_INVAL, warnlist=[NFS4ERR_ATTRNOTSUPP],
                      msg="OPEN with attr %s, which minor version 1 does "
                      "not define" % attr.name)
                continue
            check(res, NFS4ERR_ATTRNOTSUPP,
                  "Trying to OPEN with unsupported attribute")
    if count==0:
        t.pass_warn("There were no unsupported writable attributes, "
                    "nothing tested")

@ported40
def testClaimPrev(t, env):
    """OPEN with CLAIM_PREVIOUS should return NFS4ERR_RECLAIM_BAD

    Note this assumes test is run after grace period has expired.
    (To actually ensure return of _NO_GRACE, see REBT3 test)

    FLAGS: open all ported40
    XDEPEND: MKFILE
    CODE: OPEN16
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.open_file(t.word(), fh, claim_type=CLAIM_PREVIOUS, deleg_type=OPEN_DELEGATE_NONE)
    check(res, [NFS4ERR_RECLAIM_BAD, NFS4ERR_NO_GRACE],
            "Trying to OPEN with CLAIM_PREVIOUS")

@ported40
def testModeChange(t, env):
    """OPEN conflicting with mode bits

    FLAGS: open all mode000 ported40
    XDEPEND: MODE MKFILE
    CODE: OPEN17
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.close_file(t.word(), fh, stateid)
    check(res)
    ops = c.use_obj(fh) + [c.setattr({FATTR4_MODE:0})]
    res = c.compound(ops)
    check(res, msg="Setting mode of file %s to 0o000" % t.word())
    res = c.open_file(t.word(), access=OPEN4_SHARE_ACCESS_BOTH,
                      deny=OPEN4_SHARE_DENY_NONE)
    if env.opts.uid == 0:
        check(res, [NFS4_OK, NFS4ERR_ACCESS], "Opening file %s with mode=0o000" % t.word())
    else:
        check(res, NFS4ERR_ACCESS, "Opening file %s with mode=0o000" % t.word())

@ported40
def testShareConflict1(t, env):
    """OPEN conflicting with previous share
    FLAGS: open all ported40
    XDEPEND: MKFILE
    CODE: OPEN18
    """
    c = env.c1
    c.init_connection()
    file = c.homedir + [t.word()]
    c.create_confirm(t.word(), file, access=OPEN4_SHARE_ACCESS_BOTH)
    res = c.open_file(t.word(2), file, deny=OPEN4_SHARE_DENY_WRITE)
    check(res, NFS4ERR_SHARE_DENIED,
          "Trying to open a file with deny=WRITE "
          "that was already opened with access=WRITE")

@ported40
def testFailedOpen(t, env):
    """MULTIPLE: failed open should not mess up other clients' filehandles

    FLAGS: open all ported40
    XDEPEND: MKFILE MODE MKDIR
    CODE: OPEN20
    """
    c1 = env.c1
    c1.init_connection()
    # Client 1: create a file and deny others access
    fh, stateid = c1.create_confirm(t.word())
    ops = c1.use_obj(fh) + [c1.setattr({FATTR4_MODE: 0o700})]
    check(c1.compound(ops))
    # Client 2: try to open the file
    c2 = env.c2
    c2.init_connection()
    res = c2.open_file(t.word())
    # The 4.0 original expects only NFS4ERR_ACCESS.  The open also asks for
    # deny WRITE against client 1's open (access BOTH), so NFS4ERR_SHARE_DENIED
    # applies too, and RFC 8881 section 9.7 does not order the two errors.
    check(res, [NFS4ERR_ACCESS, NFS4ERR_SHARE_DENIED],
          "Opening file with mode 0o700 as 'other'")
    # Client 1: try to use fh, stateid
    res1 = c1.lock_file(t.word(), fh, stateid)
    check(res1, msg="Locking file after another client had a failed open")
    res = c1.write_file(fh, b'data', 0, stateid)
    check(res, msg="Writing with write lock")
    res = c1.unlock_file(1, fh, res1.lockid)
    check(res, msg="Unlocking file after write")
    res = c1.close_file(t.word(), fh, stateid)
    check(res, msg="Closing file after lock/write/unlock sequence")

@ported40
def testDenyRead1(t, env):
    """OPEN with access=read on a read-denied file

    FLAGS: open all ported40
    XDEPEND: MKFILE
    CODE: OPEN21
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word(), access=OPEN4_SHARE_ACCESS_BOTH,
                                   deny=OPEN4_SHARE_DENY_READ)
    # Same owner, should fail despite already having read access
    # This is stated in both 14.2.16 and 8.9
    res = c.open_file(t.word(), access=OPEN4_SHARE_ACCESS_READ,
                      deny=OPEN4_SHARE_DENY_NONE)
    check(res, NFS4ERR_SHARE_DENIED,
          "OPEN with access==read on a read-denied file")

@ported40
def testDenyRead2(t, env):
    """OPEN with access=read on a read-denied file

    NFS4ERR_SHARE_DENIED return is specified in 14.2.16
    NFS4ERR_DENIED return is specified in  8.9

    FLAGS: open all ported40
    XDEPEND: MKFILE
    CODE: OPEN22
    """
    c = env.c1
    c.init_connection()
    file = c.homedir + [t.word()]
    fh, stateid = c.create_confirm(t.word(1), file,
                                   access=OPEN4_SHARE_ACCESS_BOTH,
                                   deny=OPEN4_SHARE_DENY_READ)
    res = c.open_file(t.word(2), file, access=OPEN4_SHARE_ACCESS_READ,
                      deny=OPEN4_SHARE_DENY_NONE)
    check(res, NFS4ERR_SHARE_DENIED,
          "OPEN with access==read on a read-denied file")

@ported40
def testDenyRead3(t, env):
    """READ on a read-denied file

    NFS4ERR_LOCKED return is specified in 8.1.4:
        seems to apply to conflicts due to an OPEN(deny=x)
    NFS4ERR_ACCESS return is specified in 14.2.16:
        seems to apply to principle not having access to file
    NFS4ERR_OPENMODE return is specified in 8.1.4:
        (does not apply to special stateids) Why is this again?
        seems to apply to doing WRITE on OPEN(allow=read)

    FLAGS: open read all ported40
    XDEPEND: MKFILE
    CODE: OPEN23
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word(),
                                   access=OPEN4_SHARE_ACCESS_BOTH,
                                   deny=OPEN4_SHARE_DENY_READ)
    res = c.write_file(fh, b'data', 0, stateid)
    check(res)
    # Try to read file w/o opening
    res = c.read_file(fh)
    check(res, NFS4ERR_LOCKED, "Trying to READ a read-denied file")

@ported40
def testDenyRead3a(t, env):
    """READ on a access_write file

    NFS4_OK is allowed per sect 8.1.4 of RFC, and many clients expect it

    FLAGS: open read all ported40
    XDEPEND: MKFILE
    CODE: OPEN23b
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word(),
                                   access=OPEN4_SHARE_ACCESS_WRITE,
                                   deny=OPEN4_SHARE_DENY_NONE)
    res = c.write_file(fh, b'data', 0, stateid)
    check(res)
    # Try to read file
    res2 = c.read_file(fh, stateid=stateid)
    check(res2, NFS4_OK, "Read an access_write file", [NFS4ERR_OPENMODE])

@ported40
def testDenyRead4(t, env):
    """WRITE on a read-denied file

    FLAGS: open write all ported40
    XDEPEND: MKFILE
    CODE: OPEN24
    """
    c = env.c1
    c.init_connection()
    file = c.homedir + [t.word()]
    fh1, stateid1 = c.create_confirm(t.word(1), file,
                                     access=OPEN4_SHARE_ACCESS_BOTH,
                                     deny=OPEN4_SHARE_DENY_READ)
    res = c.write_file(fh1, b'data', 0, stateid1)
    check(res)
    # Try to write file
    fh2, stateid2 = c.open_confirm(t.word(2), file,
                                     access=OPEN4_SHARE_ACCESS_WRITE,
                                     deny=OPEN4_SHARE_DENY_NONE)
    res2 = c.write_file(fh2, b'data', 0, stateid2)
    check(res2, msg="WRITE a read-denied file")

@ported40
def testDenyWrite1(t, env):
    """OPEN with access=write on a write-denied file

    FLAGS: open all ported40
    XDEPEND: MKFILE
    CODE: OPEN25
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word(), access=OPEN4_SHARE_ACCESS_BOTH,
                                   deny=OPEN4_SHARE_DENY_WRITE)
    # Same owner, should fail despite already having read access
    # This is stated in both 14.2.16 and 8.9
    res = c.open_file(t.word(), access=OPEN4_SHARE_ACCESS_WRITE,
                      deny=OPEN4_SHARE_DENY_NONE)
    check(res, NFS4ERR_SHARE_DENIED,
          "OPEN with access==write on a write-denied file")

@ported40
def testDenyWrite2(t, env):
    """OPEN with access=write on a write-denied file

    NFS4ERR_SHARE_DENIED return is specified in 14.2.16
    NFS4ERR_DENIED return is specified in  8.9

    FLAGS: open all ported40
    XDEPEND: MKFILE
    CODE: OPEN26
    """
    c = env.c1
    c.init_connection()
    file = c.homedir + [t.word()]
    fh, stateid = c.create_confirm(t.word(1), file,
                                   access=OPEN4_SHARE_ACCESS_BOTH,
                                   deny=OPEN4_SHARE_DENY_WRITE)
    res = c.open_file(t.word(2), file, access=OPEN4_SHARE_ACCESS_WRITE,
                      deny=OPEN4_SHARE_DENY_NONE)
    check(res, NFS4ERR_SHARE_DENIED,
          "OPEN with access==write on a write-denied file")

@ported40
def testDenyWrite3(t, env):
    """WRITE a write-denied file

    see OPEN23 comments

    FLAGS: open write all ported40
    XDEPEND: MKFILE
    CODE: OPEN27
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word(),
                                   access=OPEN4_SHARE_ACCESS_BOTH,
                                   deny=OPEN4_SHARE_DENY_WRITE)
    res = c.write_file(fh, b'data', 0, stateid)
    check(res)
    # Try to write using stateid=0
    res = c.write_file(fh, b'moredata')
    check(res, NFS4ERR_LOCKED, "Trying to WRITE a write-denied file")

@ported40
def testDenyWrite4(t, env):
    """READ on a write-denied file

    FLAGS: open read all ported40
    XDEPEND: MKFILE
    CODE: OPEN28
    """
    c = env.c1
    c.init_connection()
    file = c.homedir + [t.word()]
    fh1, stateid1 = c.create_confirm(t.word(1), file,
                                     access=OPEN4_SHARE_ACCESS_BOTH,
                                     deny=OPEN4_SHARE_DENY_WRITE)
    res = c.write_file(fh1, b'data', 0, stateid1)
    check(res)
    # Try to read file
    fh2, stateid2 = c.open_confirm(t.word(2), file,
                                     access=OPEN4_SHARE_ACCESS_READ,
                                     deny=OPEN4_SHARE_DENY_NONE)
    res2 = c.read_file(fh2, stateid=stateid2)
    check(res2, msg="READ a write-denied file")
    if res2.eof != TRUE or res2.data != b'data':
        t.fail("READ returned %s, expected 'data'" % repr(res2.data))


@ported40
def testUpgrades(t, env):
    """OPEN read, write, and read-write, then close

    Inspired by a linux nfsd regression: the final close closes all the
    opens, and nfsd did that right, but some misaccounting somewhere
    leaked a file reference with the result that the filesystem would be
    unmountable after running this test.

    FLAGS: open all ported40
    XDEPEND: MKFILE
    CODE: OPEN29
    """
    c = env.c1
    c.init_connection()
    file = c.homedir + [t.word()]
    owner = t.word()
    c.create_confirm(owner, file, access=OPEN4_SHARE_ACCESS_READ,
                                     deny=OPEN4_SHARE_DENY_NONE)
    c.open_file(owner, file, access=OPEN4_SHARE_ACCESS_WRITE,
                                     deny=OPEN4_SHARE_DENY_NONE)
    res = c.open_file(owner, file, access=OPEN4_SHARE_ACCESS_BOTH,
                                     deny=OPEN4_SHARE_DENY_NONE)
    check(res)
    fh = res.resarray[-1].switch.switch.object
    stateid = res.resarray[-2].switch.switch.stateid
    c.close_file(owner, fh, stateid)
