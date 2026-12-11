# Tests ported from nfs4.0/servertests/st_getattr.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
from xdrdef.nfs4_const import *
from .environment import check
# The 4.1 nfs4lib names these helpers attr_name and attr2bitnum
from nfs4lib import attr_name as get_attr_name, attr2bitnum, bitnum2attr
get_attrbitnum_dict = lambda: attr2bitnum
import nfs_ops
from .compat40 import ported40
op = nfs_ops.NFS4ops()

def _try_mandatory(t, env, path):
    c = env.c1
    mandatory = [attr.bitnum for attr in env.attr_info if attr.mandatory]
    # don't expect rdattr_error to be a part of returned attributes
    mandatory.remove(get_attrbitnum_dict()['rdattr_error'])
    ops = c.use_obj(path)
    ops += [c.getattr(mandatory)]
    res = c.compound(ops)
    check(res)
    attrs = res.resarray[-1].obj_attributes
    unsupp = [get_attr_name(a) for a in mandatory if a not in attrs]
    if unsupp:
        t.fail("Mandatory attribute(s) %s not supported" % 'and'.join(unsupp))

def _try_write_only(env, path):
    c = env.c1
    baseops = c.use_obj(path)
    wo = [attr for attr in env.attr_info if attr.writeonly]
    for attr in wo:
        ops = baseops + [c.getattr([FATTR4_SIZE, attr.bitnum])]
        res = c.compound(ops)
        check(res, NFS4ERR_INVAL,
              "GETATTR with write-only attr %s" % attr.name)

def _try_unknown(t, c, path):
    ops = c.use_obj(path) + [c.getattr([1000])]
    res = c.compound(ops)
    # RFC 8178 section 8.2: "When an attribute is used that is not known
    # in the specified minor version, NFS4ERR_INVAL (as opposed to
    # NFS4ERR_ATTRNOTSUPP) should be returned."
    check(res, [NFS4_OK, NFS4ERR_INVAL], msg="GETTATTR with unknown attr")
    if res.status == NFS4ERR_INVAL:
        return
    attrs = res.resarray[-1].obj_attributes
    if attrs:
        t.fail("GETTATTR with unknown attr returned %s" % str(attrs))

def _try_empty(t, c, path):
    ops = c.use_obj(path) + [c.getattr([])]
    res = c.compound(ops)
    check(res, msg="GETTATTR with empty attr list")
    attrs = res.resarray[-1].obj_attributes
    if attrs:
        t.fail("GETTATTR with empty attr list returned %s" % str(attrs))

def _try_supported(t, env, path):
    c = env.c1
    mandatory = sum([attr.mask for attr in env.attr_info if attr.mandatory])
    # env.attr_info lacks most attributes NFSv4.1 adds (RFC 8881 section
    # 5.7, up to fs_charset_cap, 76).  Take the protocol's attributes
    # from the XDR instead, without the NFSv4.2 ones at minor version 1
    # (RFC 8178 section 8.2).
    all = sum([1 << b for b in bitnum2attr if env.opts.minorversion >= 2
               or b <= FATTR4_FS_CHARSET_CAP])
    supported = c.supportedAttrs(path)
    if mandatory & supported != mandatory:
        t.fail("GETATTR(FATTR4_SUPPORTED_ATTRS) did not return "
               "all mandatory attributes")
    if supported > all:
        t.fail("GETATTR(FATTR4_SUPPORTED_ATTRS) returned more than expected "
               "supported attributes for the protocol")

def _try_long(env, path):
    c = env.c1
    all = [attr.bitnum for attr in env.attr_info if not attr.writeonly]
    if env.opts.minorversion < 2:
        # NFSv4.2 attributes are not legal with minor version 1: RFC 8178
        # section 8.2 says the server should return NFS4ERR_INVAL for an
        # attribute not known in the minor version.
        all = [a for a in all if a <= FATTR4_FS_CHARSET_CAP]
    # RFC 9754 section 5 says the delegated time attributes are invalid
    # with GETATTR, so leave them out.  4.0 has no such attributes.
    all = [a for a in all if a not in (FATTR4_TIME_DELEG_ACCESS,
                                       FATTR4_TIME_DELEG_MODIFY)]
    ops = c.use_obj(path) + [c.getattr(all)]
    res = c.compound(ops)
    # Note attrs are unpacked which helps check for corruption
    check(res, msg="Asking for all legal attributes")


@ported40
def testMandFile(t, env):
    """GETATTR should return all mandatory attributes

    FLAGS: getattr file all ported40
    XDEPEND: LOOKFILE
    CODE: GATT1r
    """
    _try_mandatory(t, env, env.opts.usefile)

@ported40
def testMandDir(t, env):
    """GETATTR should return all mandatory attributes

    FLAGS: getattr dir all ported40
    XDEPEND: LOOKDIR
    CODE: GATT1d
    """
    _try_mandatory(t, env, env.opts.usedir)

@ported40
def testMandFifo(t, env):
    """GETATTR should return all mandatory attributes

    FLAGS: getattr fifo all ported40
    XDEPEND: LOOKFIFO
    CODE: GATT1f
    """
    _try_mandatory(t, env, env.opts.usefifo)

@ported40
def testMandLink(t, env):
    """GETATTR should return all mandatory attributes

    FLAGS: getattr symlink all ported40
    XDEPEND: LOOKLINK
    CODE: GATT1a
    """
    _try_mandatory(t, env, env.opts.uselink)

@ported40
def testMandSocket(t, env):
    """GETATTR should return all mandatory attributes

    FLAGS: getattr socket all ported40
    XDEPEND: LOOKSOCK
    CODE: GATT1s
    """
    _try_mandatory(t, env, env.opts.usesocket)

@ported40
def testMandChar(t, env):
    """GETATTR should return all mandatory attributes

    FLAGS: getattr char all ported40
    XDEPEND: LOOKCHAR
    CODE: GATT1c
    """
    _try_mandatory(t, env, env.opts.usechar)

@ported40
def testMandBlock(t, env):
    """GETATTR should return all mandatory attributes

    FLAGS: getattr block all ported40
    XDEPEND: LOOKBLK
    CODE: GATT1b
    """
    _try_mandatory(t, env, env.opts.useblock)

@ported40
def testNoFh(t, env):
     """GETATTR should fail with NFS4ERR_NOFILEHANDLE if no (cfh)

     FLAGS: getattr emptyfh all ported40
     CODE: GATT2
     """
     c = env.c1
     res = c.compound([c.getattr([FATTR4_SIZE])])
     check(res, NFS4ERR_NOFILEHANDLE, "GETATTR with no <cfh>")

@ported40
def testWriteOnlyFile(t, env):
    """GETATTR with write-only attrs should return NFS4ERR_INVAL

    FLAGS: getattr file all ported40
    XDEPEND: LOOKFILE
    CODE: GATT3r
    """
    _try_write_only(env, env.opts.usefile)

@ported40
def testWriteOnlyDir(t, env):
    """GETATTR with write-only attrs should return NFS4ERR_INVAL

    FLAGS: getattr dir all ported40
    XDEPEND: LOOKDIR
    CODE: GATT3d
    """
    _try_write_only(env, env.opts.usedir)

@ported40
def testWriteOnlyFifo(t, env):
    """GETATTR with write-only attrs should return NFS4ERR_INVAL

    FLAGS: getattr fifo all ported40
    XDEPEND: LOOKFIFO
    CODE: GATT3f
    """
    _try_write_only(env, env.opts.usefifo)

@ported40
def testWriteOnlyLink(t, env):
    """GETATTR with write-only attrs should return NFS4ERR_INVAL

    FLAGS: getattr symlink all ported40
    XDEPEND: LOOKLINK
    CODE: GATT3a
    """
    _try_write_only(env, env.opts.uselink)

@ported40
def testWriteOnlySocket(t, env):
    """GETATTR with write-only attrs should return NFS4ERR_INVAL

    FLAGS: getattr socket all ported40
    XDEPEND: LOOKSOCK
    CODE: GATT3s
    """
    _try_write_only(env, env.opts.usesocket)

@ported40
def testWriteOnlyChar(t, env):
    """GETATTR with write-only attrs should return NFS4ERR_INVAL

    FLAGS: getattr char all ported40
    XDEPEND: LOOKCHAR
    CODE: GATT3c
    """
    _try_write_only(env, env.opts.usechar)

@ported40
def testWriteOnlyBlock(t, env):
    """GETATTR with write-only attrs should return NFS4ERR_INVAL

    FLAGS: getattr block all ported40
    XDEPEND: LOOKBLK
    CODE: GATT3b
    """
    _try_write_only(env, env.opts.useblock)

@ported40
def testUnknownAttrFile(t, env):
    """GETATTR should not fail on unknown attributes

    Comments: This test calls GETATTR with request for attribute
    number 1000.  Servers should not fail on unknown attributes.

    FLAGS: getattr file all ported40
    XDEPEND: LOOKFILE
    CODE: GATT4r
    """
    _try_unknown(t, env.c1, env.opts.usefile)

@ported40
def testUnknownAttrDir(t, env):
    """GETATTR should not fail on unknown attributes

    Comments: This test calls GETATTR with request for attribute
    number 1000.  Servers should not fail on unknown attributes.

    FLAGS: getattr dir all ported40
    XDEPEND: LOOKDIR
    CODE: GATT4d
    """
    _try_unknown(t, env.c1, env.opts.usedir)

@ported40
def testUnknownAttrFifo(t, env):
    """GETATTR should not fail on unknown attributes

    Comments: This test calls GETATTR with request for attribute
    number 1000.  Servers should not fail on unknown attributes.

    FLAGS: getattr fifo all ported40
    XDEPEND: LOOKFIFO
    CODE: GATT4f
    """
    _try_unknown(t, env.c1, env.opts.usefifo)

@ported40
def testUnknownAttrLink(t, env):
    """GETATTR should not fail on unknown attributes

    Comments: This test calls GETATTR with request for attribute
    number 1000.  Servers should not fail on unknown attributes.

    FLAGS: getattr symlink all ported40
    XDEPEND: LOOKLINK
    CODE: GATT4a
    """
    _try_unknown(t, env.c1, env.opts.uselink)

@ported40
def testUnknownAttrSocket(t, env):
    """GETATTR should not fail on unknown attributes

    Comments: This test calls GETATTR with request for attribute
    number 1000.  Servers should not fail on unknown attributes.

    FLAGS: getattr socket all ported40
    XDEPEND: LOOKSOCK
    CODE: GATT4s
    """
    _try_unknown(t, env.c1, env.opts.usesocket)

@ported40
def testUnknownAttrChar(t, env):
    """GETATTR should not fail on unknown attributes

    Comments: This test calls GETATTR with request for attribute
    number 1000.  Servers should not fail on unknown attributes.

    FLAGS: getattr char all ported40
    XDEPEND: LOOKCHAR
    CODE: GATT4c
    """
    _try_unknown(t, env.c1, env.opts.usechar)

@ported40
def testUnknownAttrBlock(t, env):
    """GETATTR should not fail on unknown attributes

    Comments: This test calls GETATTR with request for attribute
    number 1000.  Servers should not fail on unknown attributes.

    FLAGS: getattr block all ported40
    XDEPEND: LOOKBLK
    CODE: GATT4b
    """
    _try_unknown(t, env.c1, env.opts.useblock)

@ported40
def testEmptyFile(t, env):
    """GETATTR should accept empty request

    FLAGS: getattr file all ported40
    XDEPEND: LOOKFILE
    CODE: GATT5r
    """
    _try_empty(t, env.c1, env.opts.usefile)

@ported40
def testEmptyDir(t, env):
    """GETATTR should accept empty request

    FLAGS: getattr dir all ported40
    XDEPEND: LOOKDIR
    CODE: GATT5d
    """
    _try_empty(t, env.c1, env.opts.usedir)

@ported40
def testEmptyFifo(t, env):
    """GETATTR should accept empty request

    FLAGS: getattr fifo all ported40
    XDEPEND: LOOKFIFO
    CODE: GATT5f
    """
    _try_empty(t, env.c1, env.opts.usefifo)

@ported40
def testEmptyLink(t, env):
    """GETATTR should accept empty request

    FLAGS: getattr symlink all ported40
    XDEPEND: LOOKLINK
    CODE: GATT5a
    """
    _try_empty(t, env.c1, env.opts.uselink)

@ported40
def testEmptySocket(t, env):
    """GETATTR should accept empty request

    FLAGS: getattr socket all ported40
    XDEPEND: LOOKSOCK
    CODE: GATT5s
    """
    _try_empty(t, env.c1, env.opts.usesocket)

@ported40
def testEmptyChar(t, env):
    """GETATTR should accept empty request

    FLAGS: getattr char all ported40
    XDEPEND: LOOKCHAR
    CODE: GATT5c
    """
    _try_empty(t, env.c1, env.opts.usechar)

@ported40
def testEmptyBlock(t, env):
    """GETATTR should accept empty request

    FLAGS: getattr block all ported40
    XDEPEND: LOOKBLK
    CODE: GATT5b
    """
    _try_empty(t, env.c1, env.opts.useblock)

@ported40
def testSupportedFile(t, env):
    """GETATTR(FATTR4_SUPPORTED_ATTRS) should return all mandatory attrs

    FLAGS: getattr file all ported40
    XDEPEND: LOOKFILE
    CODE: GATT6r
    """
    _try_supported(t, env, env.opts.usefile)

@ported40
def testSupportedDir(t, env):
    """GETATTR(FATTR4_SUPPORTED_ATTRS) should return all mandatory attrs

    FLAGS: getattr dir all ported40
    XDEPEND: LOOKDIR
    CODE: GATT6d
    """
    _try_supported(t, env, env.opts.usedir)

@ported40
def testSupportedFifo(t, env):
    """GETATTR(FATTR4_SUPPORTED_ATTRS) should return all mandatory attrs

    FLAGS: getattr fifo all ported40
    XDEPEND: LOOKFIFO
    CODE: GATT6f
    """
    _try_supported(t, env, env.opts.usefifo)

@ported40
def testSupportedLink(t, env):
    """GETATTR(FATTR4_SUPPORTED_ATTRS) should return all mandatory attrs

    FLAGS: getattr symlink all ported40
    XDEPEND: LOOKLINK
    CODE: GATT6a
    """
    _try_supported(t, env, env.opts.uselink)

@ported40
def testSupportedSocket(t, env):
    """GETATTR(FATTR4_SUPPORTED_ATTRS) should return all mandatory attrs

    FLAGS: getattr socket all ported40
    XDEPEND: LOOKSOCK
    CODE: GATT6s
    """
    _try_supported(t, env, env.opts.usesocket)

@ported40
def testSupportedChar(t, env):
    """GETATTR(FATTR4_SUPPORTED_ATTRS) should return all mandatory attrs

    FLAGS: getattr char all ported40
    XDEPEND: LOOKCHAR
    CODE: GATT6c
    """
    _try_supported(t, env, env.opts.usechar)

@ported40
def testSupportedBlock(t, env):
    """GETATTR(FATTR4_SUPPORTED_ATTRS) should return all mandatory attrs

    FLAGS: getattr block all ported40
    XDEPEND: LOOKBLK
    CODE: GATT6b
    """
    _try_supported(t, env, env.opts.useblock)

@ported40
def testLongFile(t, env):
    """GETATTR should not fail when ask for all legal attributes

    FLAGS: getattr file all ported40
    XDEPEND: LOOKFILE
    CODE: GATT7r
    """
    _try_long(env, env.opts.usefile)

@ported40
def testLongDir(t, env):
    """GETATTR should not fail when ask for all legal attributes

    FLAGS: getattr dir all ported40
    XDEPEND: LOOKDIR
    CODE: GATT7d
    """
    _try_long(env, env.opts.usedir)

@ported40
def testLongFifo(t, env):
    """GETATTR should not fail when ask for all legal attributes

    FLAGS: getattr fifo all ported40
    XDEPEND: LOOKFIFO
    CODE: GATT7f
    """
    _try_long(env, env.opts.usefifo)

@ported40
def testLongLink(t, env):
    """GETATTR should not fail when ask for all legal attributes

    FLAGS: getattr symlink all ported40
    XDEPEND: LOOKLINK
    CODE: GATT7a
    """
    _try_long(env, env.opts.uselink)

@ported40
def testLongSocket(t, env):
    """GETATTR should not fail when ask for all legal attributes

    FLAGS: getattr socket all ported40
    XDEPEND: LOOKSOCK
    CODE: GATT7s
    """
    _try_long(env, env.opts.usesocket)

@ported40
def testLongChar(t, env):
    """GETATTR should not fail when ask for all legal attributes

    FLAGS: getattr char all ported40
    XDEPEND: LOOKCHAR
    CODE: GATT7c
    """
    _try_long(env, env.opts.usechar)

@ported40
def testLongBlock(t, env):
    """GETATTR should not fail when ask for all legal attributes

    FLAGS: getattr block all ported40
    XDEPEND: LOOKBLK
    CODE: GATT7b
    """
    _try_long(env, env.opts.useblock)

@ported40
def testFSLocations(t, env):
    """GETATTR on FSLocations

    FLAGS: getattr fslocations all ported40
    XDEPEND: LOOKFILE
    CODE: GATT8
    """
    c = env.c1
    ops = c.use_obj(env.opts.usefile)
    ops += [c.getattr([FATTR4_FS_LOCATIONS])]
    res = c.compound(ops)
    check(res, [NFS4_OK, NFS4ERR_ATTRNOTSUPP], "GETATTR(fs_locations)")
    if res.status == NFS4ERR_ATTRNOTSUPP:
        t.fail_support("fs_locations not a supported attribute")
    # print(res.resarray[-1].obj_attributes)

@ported40
def testLotsofGetattrsFile(t, env):
    """Send lots of getattrs

    FLAGS: getattr file all ported40
    XDEPEND: LOOKFILE
    CODE: GATT9
    """
    c = env.c1
    mandatory = [attr.bitnum for attr in env.attr_info if attr.mandatory]
    ops = c.use_obj(env.opts.usefile)
    for i in range(90):
        ops += [c.getattr(mandatory)]
    res = c.compound(ops)
    # RFC 8881 has no NFS4ERR_RESOURCE.  A COMPOUND too long for the
    # session gets NFS4ERR_TOO_MANY_OPS (section 15.1.3.11), and a reply
    # too large gets NFS4ERR_REP_TOO_BIG (section 15.1.3.6).
    # The GETATTR row of section 15.2 also allows REQ_TOO_BIG and
    # REP_TOO_BIG_TO_CACHE.
    check(res, [NFS4_OK, NFS4ERR_TOO_MANY_OPS, NFS4ERR_REQ_TOO_BIG,
                NFS4ERR_REP_TOO_BIG, NFS4ERR_REP_TOO_BIG_TO_CACHE])

@ported40
def testOwnerName(t, env):
    """GETATTR on owner

    FLAGS: getattr all ported40
    XDEPEND: LOOKFILE
    CODE: GATT10
    """
    c = env.c1
    ops = c.use_obj(env.opts.usefile)
    ops += [c.getattr([FATTR4_OWNER])]
    res = c.compound(ops)
    check(res, [NFS4_OK, NFS4ERR_ATTRNOTSUPP], "GETATTR(owner)")
    if res.status == NFS4ERR_ATTRNOTSUPP:
        t.fail_support("owner not a supported attribute")
    # print(res.resarray[-1].obj_attributes)

@ported40
def testArchive(t, env):
    """GETATTR on "archive" attribute

    FLAGS: getattr all ported40
    XDEPEND: LOOKFILE
    CODE: GATT11a
    """
    c = env.c1
    ops = c.use_obj(env.opts.usefile)
    ops += [c.getattr([FATTR4_ARCHIVE])]
    res = c.compound(ops)
    check(res, [NFS4_OK, NFS4ERR_ATTRNOTSUPP], "GETATTR(archive)")
    if res.status == NFS4ERR_ATTRNOTSUPP:
        t.fail_support("archive not a supported attribute")

@ported40
def testHidden(t, env):
    """GETATTR on "hidden" attribute

    FLAGS: getattr all ported40
    XDEPEND: LOOKFILE
    CODE: GATT11b
    """
    c = env.c1
    ops = c.use_obj(env.opts.usefile)
    ops += [c.getattr([FATTR4_HIDDEN])]
    res = c.compound(ops)
    check(res, [NFS4_OK, NFS4ERR_ATTRNOTSUPP], "GETATTR(hidden)")
    if res.status == NFS4ERR_ATTRNOTSUPP:
        t.fail_support("hidden not a supported attribute")

@ported40
def testMimetype(t, env):
    """GETATTR on "mimetype" attribute

    FLAGS: getattr all ported40
    XDEPEND: LOOKFILE
    CODE: GATT11c
    """
    c = env.c1
    ops = c.use_obj(env.opts.usefile)
    ops += [c.getattr([FATTR4_MIMETYPE])]
    res = c.compound(ops)
    check(res, [NFS4_OK, NFS4ERR_ATTRNOTSUPP], "GETATTR(mimetype)")
    if res.status == NFS4ERR_ATTRNOTSUPP:
        t.fail_support("mimetype not a supported attribute")

@ported40
def testQuotaAvailHard(t, env):
    """GETATTR on "quota avail hard" attribute

    FLAGS: getattr all ported40
    XDEPEND: LOOKFILE
    CODE: GATT11d
    """
    c = env.c1
    ops = c.use_obj(env.opts.usefile)
    ops += [c.getattr([FATTR4_QUOTA_AVAIL_HARD])]
    res = c.compound(ops)
    check(res, [NFS4_OK, NFS4ERR_ATTRNOTSUPP], "GETATTR(quota_avail_hard)")
    if res.status == NFS4ERR_ATTRNOTSUPP:
        t.fail_support("quota_avail_hard not a supported attribute")

@ported40
def testQuotaAvailSoft(t, env):
    """GETATTR on "quota avail soft" attribute

    FLAGS: getattr all ported40
    XDEPEND: LOOKFILE
    CODE: GATT11e
    """
    c = env.c1
    ops = c.use_obj(env.opts.usefile)
    ops += [c.getattr([FATTR4_QUOTA_AVAIL_SOFT])]
    res = c.compound(ops)
    check(res, [NFS4_OK, NFS4ERR_ATTRNOTSUPP], "GETATTR(quota_avail_soft)")
    if res.status == NFS4ERR_ATTRNOTSUPP:
        t.fail_support("quota_avail_soft not a supported attribute")

@ported40
def testQuotaUsed(t, env):
    """GETATTR on "quota used" attribute

    FLAGS: getattr all ported40
    XDEPEND: LOOKFILE
    CODE: GATT11f
    """
    c = env.c1
    ops = c.use_obj(env.opts.usefile)
    ops += [c.getattr([FATTR4_QUOTA_USED])]
    res = c.compound(ops)
    check(res, [NFS4_OK, NFS4ERR_ATTRNOTSUPP], "GETATTR(quota_used)")
    if res.status == NFS4ERR_ATTRNOTSUPP:
        t.fail_support("quota_used not a supported attribute")

@ported40
def testSystem(t, env):
    """GETATTR on "system" attribute

    FLAGS: getattr all ported40
    XDEPEND: LOOKFILE
    CODE: GATT11g
    """
    c = env.c1
    ops = c.use_obj(env.opts.usefile)
    ops += [c.getattr([FATTR4_SYSTEM])]
    res = c.compound(ops)
    check(res, [NFS4_OK, NFS4ERR_ATTRNOTSUPP], "GETATTR(system)")
    if res.status == NFS4ERR_ATTRNOTSUPP:
        t.fail_support("system not a supported attribute")

@ported40
def testTimeBackup(t, env):
    """GETATTR on "time backup" attribute

    FLAGS: getattr all ported40
    XDEPEND: LOOKFILE
    CODE: GATT11h
    """
    c = env.c1
    ops = c.use_obj(env.opts.usefile)
    ops += [c.getattr([FATTR4_TIME_BACKUP])]
    res = c.compound(ops)
    check(res, [NFS4_OK, NFS4ERR_ATTRNOTSUPP], "GETATTR(time_backup)")
    if res.status == NFS4ERR_ATTRNOTSUPP:
        t.fail_support("time_backup not a supported attribute")

@ported40
def testTimeAccessSet(t, env):
    """GETATTR on "time access set" attribute (write-only)

    FLAGS: getattr all ported40
    XDEPEND: LOOKFILE
    CODE: GATT11i
    """
    c = env.c1
    ops = c.use_obj(env.opts.usefile)
    ops += [c.getattr([FATTR4_TIME_ACCESS_SET])]
    res = c.compound(ops)
    check(res, [NFS4ERR_INVAL, NFS4ERR_ATTRNOTSUPP], "GETATTR(time_access_set)")
    if res.status == NFS4ERR_ATTRNOTSUPP:
        t.fail_support("time_access_set not a supported attribute")

@ported40
def testTimeModifySet(t, env):
    """GETATTR on "time modify set" attribute (write-only)

    FLAGS: getattr all ported40
    XDEPEND: LOOKFILE
    CODE: GATT11j
    """
    c = env.c1
    ops = c.use_obj(env.opts.usefile)
    ops += [c.getattr([FATTR4_TIME_MODIFY_SET])]
    res = c.compound(ops)
    check(res, [NFS4ERR_INVAL, NFS4ERR_ATTRNOTSUPP], "GETATTR(time_modify_set)")
    if res.status == NFS4ERR_ATTRNOTSUPP:
        t.fail_support("time_modify_set not a supported attribute")

####################################################

    def xxxtestMountedOnFileid(self):
        """GETATTR(FATTR4_MOUNTED_ON_FILEID)

        This DOES NOT work on standard test tree.  It assumes that pseudofs
        root / and pseudo fs node /unix exist, and that /unix is a mountpoint
        of an exported file system. The fsid of "/" should differ from the
        fsid of "/unix", and the mounted_on_fileid should != the filed with
        both the Getattr of "/unix" and the Readdir of "/".
        """

        request = [FATTR4_MOUNTED_ON_FILEID, FATTR4_FILEID, FATTR4_FSID]
        lookupops = [op.lookup("unix")]
        ops = [op.putrootfh()]
        ops.append(self.ncl.getattr(request))
        ops += lookupops
        ops.append(self.ncl.getattr(request))
        res = self.ncl.do_ops(ops)
        self.assert_OK(res)
        print
        print("From Getattr / - ", res.resarray[-3].obj_attributes)
        print
        print("From Getattr /unix - ", res.resarray[-1].obj_attributes)

        ops = [op.putrootfh()]
        attrmask = nfs4lib.list2bitmap(request)
        ops.append(self.ncl.readdir(attr_request=attrmask))
        res = self.ncl.do_ops(ops)
        self.assert_OK(res)

        # Find 'user' (note this assumes dir listing is small enough that
        # the whole listing was returned)
        reply = res.resarray[-1].switch.switch.reply
        entry = reply.entries[0]
        while 1:
            if entry.name=="unix":
                break
            if not entry.nextentry:
                self.fail("Could not find mountpoint /unix")
            entry = entry.nextentry[0]
        print("From Readdir / - ", entry.attrs)
