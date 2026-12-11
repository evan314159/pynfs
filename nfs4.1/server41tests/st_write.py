# Tests ported from nfs4.0/servertests/st_write.py.  The tests keep their
# 4.0 codes, carry the ported40 flag, and run over NFSv4.1 sessions
# through compat40.
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import *
from .environment import check, compareTimes, makeBadID, makeBadIDganesha, makeStaleId
import struct
from rpc.security import AuthSys
from rpc.rpc import RPCError
import nfs_ops
from .compat40 import ported40
op = nfs_ops.NFS4ops()

_text = b'write data' # len=10

def _compare(t, res, expect, eof=True):
    check(res, msg="READ after WRITE")
    count = len(res.data)
    if res.data != expect[:count]:
        t.fail("READ returned %s, expected %s" %
               (repr(res.data), repr(expect)))
    if count < len(expect):
        if res.eof:
             t.fail("READ returned EOF after getting %s, expected %s" %
                   (repr(res.data), repr(expect)))
        else:
             t.pass_warn("READ returned %i characters, expected %i" %
                        (count, len(expect)))
    if res.eof != eof:
        if eof:
            t.fail("READ to file end returned without EOF set")
        else:
            t.fail("READ unexpectedly returned EOF")

#############################################

@ported40
def testSimpleWrite(t, env):
    """WRITE with stateid=zeros and UNSTABLE4

    FLAGS: write all ported40
    XDEPEND: MKFILE
    CODE: WRT1
    """
    c = env.c1
    c.init_connection()
    attrs = {FATTR4_SIZE: 32, FATTR4_MODE: 0o644}
    fh, stateid = c.create_confirm(t.word(), attrs=attrs,
                                   deny=OPEN4_SHARE_DENY_NONE)
    res = c.write_file(fh, _text, how=UNSTABLE4)
    check(res, msg="WRITE with stateid=zeros and UNSTABLE4")
    res = c.read_file(fh, 0, 20)
    _compare(t, res, _text + b'\0'*(20-len(_text)), False)

@ported40
def testSimpleWrite2(t, env):
    """WRITE with stateid=zeros changing size

    FLAGS: write all ported40
    XDEPEND: MKFILE
    CODE: WRT1b
    """
    c = env.c1
    c.init_connection()
    attrs = {FATTR4_SIZE: 32, FATTR4_MODE: 0o644}
    fh, stateid = c.create_confirm(t.word(), attrs=attrs,
                                   deny=OPEN4_SHARE_DENY_NONE)
    res = c.write_file(fh, _text, 30)
    check(res, msg="WRITE with stateid=zeros changing size")
    res = c.read_file(fh, 25, 20)
    _compare(t, res, b'\0'*5 + _text, True)

@ported40
def testStateidOne(t, env):
    """WRITE with stateid=ones and DATA_SYNC4

    FLAGS: write all ported40
    XDEPEND: MKFILE
    CODE: WRT2
    """
    c = env.c1
    c.init_connection()
    attrs = {FATTR4_SIZE: 32, FATTR4_MODE: 0o644}
    fh, stateid = c.create_confirm(t.word(), attrs=attrs,
                                   deny=OPEN4_SHARE_DENY_NONE)
    res = c.write_file(fh, _text, 5, env.stateid1, DATA_SYNC4)
    check(res, msg="WRITE with stateid=ones and DATA_SYNC4")
    if res.committed == UNSTABLE4:
        t.fail("WRITE asked for DATA_SYNC4, got UNSTABLE4")
    res = c.read_file(fh, 0, 20)
    _compare(t, res, b'\0'*5 + _text + b'\0'*(20-5-len(_text)), False)

@ported40
def testWithOpen(t, env):
    """WRITE with openstateid and FILE_SYNC4

    FLAGS: write all ported40
    XDEPEND: MKFILE
    CODE: WRT3
    """
    c = env.c1
    c.init_connection()
    attrs = {FATTR4_SIZE: 32, FATTR4_MODE: 0o644}
    fh, stateid = c.create_confirm(t.word(), attrs=attrs)
    res = c.write_file(fh, _text, 50, stateid, FILE_SYNC4)
    check(res, msg="WRITE with openstateid and FILE_SYNC4")
    if res.committed != FILE_SYNC4:
        t.fail("WRITE asked for FILE_SYNC4, did not get it")
    res = c.read_file(fh, 0, 100)
    _compare(t, res, b'\0'*50 + _text, True)

@ported40
def testNoData(t, env):
    """WRITE with no data

    FLAGS: write all ported40
    XDEPEND: MKFILE
    CODE: WRT4
    """
    c = env.c1
    c.init_connection()
    attrs = {FATTR4_SIZE: 32, FATTR4_MODE: 0o644}
    fh, stateid = c.create_confirm(t.word(), attrs=attrs)
    time_prior = c.do_getattr(FATTR4_TIME_MODIFY, fh)
    env.sleep(1)
    res = c.write_file(fh, b'', 5, stateid)
    check(res, msg="WRITE with no data")
    if res.count:
        t.fail("WRITE with no data returned count=%i" % res.count)
    # Now ensure time_modify was unchanged.  pynfs takes the strictest
    # reading here.  RFC 8881 section 18.32.3 says a zero-count WRITE
    # succeeds, but does not say whether time_modify changes.
    time_after = c.do_getattr(FATTR4_TIME_MODIFY, fh)
    if compareTimes(time_prior,time_after) != 0:
        t.fail("WRITE with no data affected time_modify")

#WRT5 permanently retired

@ported40
def testMaximumData(t, env):
    """WRITE with the maximum size, READ it back and compare

    FLAGS: write read all ported40
    XDEPEND: MKFILE
    CODE: WRT5a
    """
    c = env.c1
    c.init_connection()
    maxread, maxwrite = _get_iosize(t, c, c.homedir)
    maxio = min(maxread, maxwrite)
    fh, stateid = c.create_confirm(t.word())
    pattern=b"abcdefghijklmnop"
    data = pattern * (maxio // len(pattern)) + b"q" * (maxio % len(pattern))
    # Write the data
    pos = 0
    while pos < len(data):
        res = c.write_file(fh, data[pos:], pos, stateid)
        check(res, msg="WRITE with a large amount of data")
        pos += res.count
        if res.count == 0:
            t.fail("WRITE with a large amount of data returned count=0")
    # Read the data back in
    eof = False
    newdata = b''
    while not eof:
        res = c.read_file(fh, len(newdata), len(data) - len(newdata), stateid)
        check(res, msg="READ with large amount of data")
        newdata += res.data
        eof = res.eof
    if data != newdata:
        t.fail("READ did not correspond to WRITE with large dataset")

@ported40
def testTooLargeData(t, env):
    """WRITE with 10^6 more than the maximum size

    FLAGS: write read all ported40
    XDEPEND: MKFILE
    CODE: WRT5b
    """
    c = env.c1
    c.init_connection()
    maxread, maxwrite = _get_iosize(t, c, c.homedir)
    fh, stateid = c.create_confirm(t.word())
    data = b"a" * (maxwrite + 1000000)
    try:
        # We don't care much what the server does, this is just a check
        # to make sure it doesn't crash.
        res = c.write_file(fh, data, 0, stateid)
    except (RPCError, OSError):
        # The 4.0 original used a bare except, which also hid the str/bytes
        # TypeError.  Only RPC and socket errors are accepted now.
        # Linux knfsd closes the socket when the write is too large.
        # Ganesha returns GARBAGE_ARGS.  Either is fine.
        pass

@ported40
def testDir(t, env):
    """WRITE to a dir should return NFS4ERR_ISDIR

    FLAGS: write dir all ported40
    XDEPEND: MKDIR
    CODE: WRT6d
    """
    c = env.c1
    path = c.homedir + [t.word()]
    res = c.create_obj(path)
    check(res)
    res = c.write_file(path, _text)
    check(res, NFS4ERR_ISDIR, "WRITE to a dir")

@ported40
def testLink(t, env):
    """WRITE to a non-file should return NFS4ERR_INVAL

    FLAGS: write symlink all ported40
    XDEPEND: MKLINK
    CODE: WRT6a
    """
    c = env.c1
    path = c.homedir + [t.word()]
    res = c.create_obj(path, NF4LNK)
    check(res)
    res = c.write_file(path, _text)
    # RFC 8881 section 15.1.2.8: NFS4ERR_SYMLINK is the error for a
    # symbolic link.  WRITE's description does not name the error, and
    # section 15.2 lists NFS4ERR_INVAL for WRITE, so INVAL warns.
    check(res, NFS4ERR_SYMLINK, "WRITE to a symlink",
          warnlist=[NFS4ERR_INVAL])

@ported40
def testBlock(t, env):
    """WRITE to a non-file should return NFS4ERR_INVAL

    FLAGS: write block all ported40
    XDEPEND: MKBLK
    CODE: WRT6b
    """
    c = env.c1
    path = c.homedir + [t.word()]
    res = c.create_obj(path, NF4BLK)
    check(res)
    res = c.write_file(path, _text)
    # RFC 8881 section 15.1.2.9: NFS4ERR_WRONG_TYPE replaces the "less-
    # specific error NFS4ERR_INVAL" of NFSv4.0.  WRITE's description does
    # not name the error, and section 15.2 lists NFS4ERR_INVAL for WRITE,
    # so INVAL warns.
    check(res, NFS4ERR_WRONG_TYPE, warnlist=[NFS4ERR_INVAL], msg="WRITE to a block device")

@ported40
def testChar(t, env):
    """WRITE to a non-file should return NFS4ERR_INVAL

    FLAGS: write char all ported40
    XDEPEND: MKCHAR
    CODE: WRT6c
    """
    c = env.c1
    path = c.homedir + [t.word()]
    res = c.create_obj(path, NF4CHR)
    check(res)
    res = c.write_file(path, _text)
    # RFC 8881 section 15.1.2.9: NFS4ERR_WRONG_TYPE replaces the "less-
    # specific error NFS4ERR_INVAL" of NFSv4.0.  WRITE's description does
    # not name the error, and section 15.2 lists NFS4ERR_INVAL for WRITE,
    # so INVAL warns.
    check(res, NFS4ERR_WRONG_TYPE, warnlist=[NFS4ERR_INVAL], msg="WRITE to a character device")

@ported40
def testFifo(t, env):
    """WRITE to a non-file should return NFS4ERR_INVAL

    FLAGS: write fifo all ported40
    XDEPEND: MKFIFO
    CODE: WRT6f
    """
    c = env.c1
    path = c.homedir + [t.word()]
    res = c.create_obj(path, NF4FIFO)
    check(res)
    res = c.write_file(path, _text)
    # RFC 8881 section 15.1.2.9: NFS4ERR_WRONG_TYPE replaces the "less-
    # specific error NFS4ERR_INVAL" of NFSv4.0.  WRITE's description does
    # not name the error, and section 15.2 lists NFS4ERR_INVAL for WRITE,
    # so INVAL warns.
    check(res, NFS4ERR_WRONG_TYPE, warnlist=[NFS4ERR_INVAL], msg="WRITE to a fifo")

@ported40
def testSocket(t, env):
    """WRITE to a non-file should return NFS4ERR_INVAL

    FLAGS: write socket all ported40
    XDEPEND: MKSOCK
    CODE: WRT6s
    """
    c = env.c1
    path = c.homedir + [t.word()]
    res = c.create_obj(path, NF4SOCK)
    check(res)
    res = c.write_file(path, _text)
    # RFC 8881 section 15.1.2.9: NFS4ERR_WRONG_TYPE replaces the "less-
    # specific error NFS4ERR_INVAL" of NFSv4.0.  WRITE's description does
    # not name the error, and section 15.2 lists NFS4ERR_INVAL for WRITE,
    # so INVAL warns.
    check(res, NFS4ERR_WRONG_TYPE, warnlist=[NFS4ERR_INVAL], msg="WRITE to a socket")

@ported40
def testNoFh(t, env):
    """WRITE with no (cfh) should return NFS4ERR_NOFILEHANDLE

    FLAGS: write emptyfh all ported40
    CODE: WRT7
    """
    c = env.c1
    res = c.write_file(None, _text)
    check(res, NFS4ERR_NOFILEHANDLE, "WRITE with no <cfh>")

@ported40
def testOpenMode(t, env):
    """WRITE with file opened in READ mode should return NFS4ERR_OPENMODE

    FLAGS: write all ported40
    XDEPEND: MKFILE
    CODE: WRT8
    """
    c = env.c1
    c.init_connection()
    attrs = {FATTR4_SIZE: 32, FATTR4_MODE: 0o644}
    fh, stateid = c.create_confirm(t.word(), attrs=attrs,
                                   access=OPEN4_SHARE_ACCESS_READ)
    res = c.write_file(fh, _text, 0, stateid)
    check(res, NFS4ERR_OPENMODE, "WRITE with file opened in READ mode")

@ported40
def testShareDeny(t, env):
    """WRITE to file with DENY set should return NFS4ERR_LOCKED

    See RFC 8881 section 8.2.3, the anonymous stateid

    FLAGS: write all ported40
    XDEPEND: MKFILE
    CODE: WRT9
    """
    c = env.c1
    c.init_connection()
    attrs = {FATTR4_SIZE: 32, FATTR4_MODE: 0o644}
    fh, stateid = c.create_confirm(t.word(), attrs=attrs,
                                   deny=OPEN4_SHARE_DENY_WRITE)
    res = c.write_file(fh, _text)
    # pynfs takes the strictest reading here.  RFC 8881 section 8.2.3 only
    # says access is denied, and does not name NFS4ERR_LOCKED.
    check(res, NFS4ERR_LOCKED, "WRITE to file with DENY set")

# WRT10 requires a server specific manipulation of the stateid
#       each server will have it's own implementation, there is
#       no general version.
@ported40
def testBadStateidGanesha(t, env):
    """WRITE with bad stateid should return NFS4ERR_BAD_STATEID

    FLAGS: ganesha ported40
    XDEPEND: MKFILE
    CODE: WRT10g
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.write_file(fh, _text, 0, makeBadIDganesha(stateid))
    check(res, NFS4ERR_BAD_STATEID, "WRITE with bad stateid")

@ported40
def testStaleStateid(t, env):
    """WRITE with stale stateid should return NFS4ERR_BAD_STATEID

    FLAGS: write staleid all ported40
    XDEPEND: MKFILE
    CODE: WRT11
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    res = c.write_file(fh, _text, 0, makeStaleId(stateid))
    # makeStaleId edits the server's opaque stateid, which RFC 8881 does not
    # define (section 8.2.4 says only that stateids are opaque to clients).
    # RFC 8881 section 15.1.16.5: NFS4ERR_STALE_STATEID "is moot in
    # NFSv4.1", and section 15.2 does not list it for WRITE.  A stateid
    # that designates no state gets NFS4ERR_BAD_STATEID (section 8.2.4).
    check(res, NFS4ERR_BAD_STATEID, "WRITE with stale stateid")

@ported40
def testOldStateid(t, env):
    """WRITE with old stateid should return NFS4ERR_OLD_STATEID

    FLAGS: write oldid all ported40
    XDEPEND: MKFILE
    CODE: WRT12
    """
    c = env.c1
    c.init_connection()
    res = c.create_file(t.word(), access=OPEN4_SHARE_ACCESS_READ,
                        deny=OPEN4_SHARE_DENY_NONE)
    check(res, msg="Creating file %s" % t.word())
    oldstateid = res.resarray[-2].switch.switch.stateid
    fh, stateid = c.confirm(t.word(), res)
    # NFSv4.1 has no OPEN_CONFIRM to advance the seqid.  An OPEN upgrade
    # does: "the server is required to increment the "seqid" field by one
    # whenever it returns a stateid for the same state-owner/file/type
    # combination and there is some change in the set of locks" (RFC 8881
    # section 8.2.2).
    fh, stateid = c.open_confirm(t.word(), access=OPEN4_SHARE_ACCESS_BOTH,
                                 deny=OPEN4_SHARE_DENY_NONE)
    res = c.write_file(fh, _text, 0, oldstateid)
    check(res, NFS4ERR_OLD_STATEID, "WRITE with old stateid")

@ported40
def testDoubleWrite(t, env):
    """Two WRITEs in a compound

    FLAGS: write all ported40
    XDEPEND: MKFILE
    CODE: WRT13
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word(), deny=OPEN4_SHARE_DENY_NONE)
    ops = c.use_obj(fh)
    ops += [op.write(stateid4(0, b''), 0, UNSTABLE4, b'one')]
    ops += [op.write(stateid4(0, b''), 3, UNSTABLE4, b'two')]
    res = c.compound(ops)
    # The 4.0 original does not check the result of the compound.
    check(res, msg="compound with two WRITE operations")
    res = c.read_file(fh, 0, 6)
    _compare(t, res, b'onetwo', True)

def _get_iosize(t, c, path):
    d = c.do_getattrdict(path, [FATTR4_MAXREAD, FATTR4_MAXWRITE])
    # I can't find any official minimums, so these are arbitrary:
    if FATTR4_MAXREAD not in d:
        d[FATTR4_MAXREAD] = 128
    if FATTR4_MAXWRITE not in d:
        d[FATTR4_MAXWRITE] = 128
    return d[FATTR4_MAXREAD], d[FATTR4_MAXWRITE]

@ported40
def testLargeWrite(t, env):
    """large WRITE

    FLAGS: write all ported40
    XDEPEND: MKFILE
    CODE: WRT14
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word(), deny=OPEN4_SHARE_DENY_NONE)
    maxread, maxwrite = _get_iosize(t, c, c.homedir)
    res = c.write_file(fh, b'A'*maxwrite, how=UNSTABLE4)
    check(res, msg="WRITE with stateid=zeros and UNSTABLE4")

@ported40
def testSizes(t, env):
    """bunch of various-sized writes

    FLAGS: write all ported40
    XDEPEND: MKFILE
    CODE: WRT15
    """

    min = 0;
    max = 8192;
    buf = b""
    # I've found it helpful when tracking down decoding errors to know
    # where in the packet a given word or data came from; this helps:
    for i in range(0, (max+3)//4):
        buf += struct.pack('>L', i);
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word(), deny=OPEN4_SHARE_DENY_NONE)
    for i in range(0, max):
        ops = c.use_obj(fh)
        ops += [op.write(stateid4(0, b''), 0, UNSTABLE4, buf[0:i])]
        ops += [c.getattr([FATTR4_SIZE]), c.getattr([FATTR4_SIZE])]
        res = c.compound(ops)
        check(res, msg="length %d WRITE" % i)

@ported40
def testLargeReadWrite(t, env):
    """Compound with large READ and large WRITE

    FLAGS: write ganesha ported40
    XDEPEND: MKFILE
    CODE: WRT16
    """
    c = env.c1
    c.init_connection()
    maxread, maxwrite = _get_iosize(t, c, c.homedir)
    # linux server really should be able to handle (maxread, maxwrite)
    # but can't:
    # Integer division, since / gives a float in Python 3 (the 4.0 original
    # used /).
    size = min(maxread//4, maxwrite//4)
    writedata = b'A'*size
    attrs = {FATTR4_SIZE: size}
    fh, stateid = c.create_confirm(t.word(), attrs=attrs,
                                    deny=OPEN4_SHARE_DENY_NONE)
    ops = c.use_obj(fh)
    ops += [op.read(stateid, 0, size)]
    ops += [op.write(stateid, 0, UNSTABLE4, writedata)]
    res = c.compound(ops)
    check(res)
    data = res.resarray[-2].switch.switch.data
    if len(data) != len(writedata):
        t.fail("READ returned %d bytes, expected %d" %
                           (len(data), len(writedata)))
    if (data != b'\0'*size):
        t.fail("READ returned unexpected data")
    res = c.read_file(fh, 0, size)
    _compare(t, res, writedata, True)

@ported40
def testMultipleReadWrites(t,env):
    """Compound with multiple writes, then compound with multiple reads

    FLAGS: write ganesha ported40
    XDEPEND: MKFILE
    CODE: WRT17
    """
    # note: some overlapping ranges might be a good idea too.

    # random offsets, one on a 4096-byte page boundary:
    offsets = [0, 516, 3025, 7026, 8192, 15284]
    # Bytes and integer division, since this is Python 3 (the 4.0 original
    # used a str and /).
    data = b""
    for i in range(0, (offsets[-1] + 3)//4):
        data += struct.pack('>L', i)
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    ops = c.use_obj(fh)
    for i in range(0, len(offsets) - 1):
        ops += [op.write(stateid, offsets[i], UNSTABLE4,
                         data[offsets[i]:offsets[i+1]])]
    res = c.compound(ops)
    check(res, msg="compound with multiple WRITE operations")
    ops = c.use_obj(fh)
    # read using different offsets, just for fun:
    read_offsets = [0, 9010, 9011, 12288, 15284]
    for i in range(0, len(read_offsets) - 1):
        offset = read_offsets[i]
        bytes = read_offsets[i+1] - offset;
        ops += [op.read(stateid, offset, bytes)]
    res = c.compound(ops)
    check(res, msg="compound with multiple READ operations")
    for i in range(0, len(read_offsets) - 2):
        resdata = res.resarray[i + 1 - len(read_offsets)].switch.switch.data
        expect = data[read_offsets[i]:read_offsets[i+1]]
        if len(resdata) != len(expect):
            t.fail("READ %d got %d bytes, expected %d" %
                    (i+1, len(resdata), len(expect)))
        if resdata != expect:
            t.fail("READ %d returned %s, expected %s" %
                    (i+1, repr(resdata), repr(expect)))

@ported40
def testChangeGranularityWrite(t, env):
    """Rapidly repeated WRITE(UNSTABLE4) should change changeattr

    FLAGS: write all ported40
    XDEPEND: MODE MKFILE
    CODE: WRT18
    """
    c = env.c1
    c.init_connection()
    fh, stateid = c.create_confirm(t.word())
    attrlist = [FATTR4_CHANGE, FATTR4_TIME_METADATA]
    ops = c.use_obj(fh) + [c.getattr(attrlist)] \
        + [op.write(stateid, 0,  UNSTABLE4, _text)] + [c.getattr(attrlist)] \
        + [op.write(stateid, 10, UNSTABLE4, _text)] + [c.getattr(attrlist)] \
        + [op.write(stateid, 20, UNSTABLE4, _text)] + [c.getattr(attrlist)] \
        + [op.write(stateid, 30, UNSTABLE4, _text)] + [c.getattr(attrlist)]
    res = c.compound(ops)
    check(res)
    chattr1 = res.resarray[1].obj_attributes[FATTR4_CHANGE]
    chattr2 = res.resarray[3].obj_attributes[FATTR4_CHANGE]
    chattr3 = res.resarray[5].obj_attributes[FATTR4_CHANGE]
    chattr4 = res.resarray[7].obj_attributes[FATTR4_CHANGE]
    if chattr1 == chattr2 or chattr2 == chattr3 or chattr3 == chattr4:
        t.fail("consecutive WRITE's don't change change attribute")

    ctime1 = res.resarray[1].obj_attributes[FATTR4_TIME_METADATA]
    ctime2 = res.resarray[3].obj_attributes[FATTR4_TIME_METADATA]
    ctime3 = res.resarray[5].obj_attributes[FATTR4_TIME_METADATA]
    ctime4 = res.resarray[7].obj_attributes[FATTR4_TIME_METADATA]
    if compareTimes(ctime1, ctime2) == 0 or compareTimes(ctime2, ctime3) == 0 or compareTimes(ctime3, ctime4) == 0:
        t.pass_warn("consecutive WRITE's don't all change time_metadata")

@ported40
def testStolenStateid(t, env):
    """WRITE with incorrect permissions and somebody else's stateid

    FLAGS: write all ported40
    XDEPEND: MKFILE
    CODE: WRT19
    """
    c = env.c1
    c.init_connection()
    res = c.create_file(t.word(), attrs={FATTR4_MODE: 0o600})
    fh, stateid = c.confirm(t.word(), res)
    # compat40 clients have no security attribute to swap.  Send the
    # WRITE with the other credential instead.
    cred = AuthSys().init_cred(uid=3912, gid=2422, name=b"whatever",
                               stamp=0, gids=[])
    ops = c.use_obj(fh) + [op.write(stateid, 0, FILE_SYNC4, _text)]
    res = c.compound(ops, credinfo=cred)
    # The 4.0 original also accepts NFS4ERR_PERM.  RFC 8881 section 15.2
    # does not list it for WRITE, so only NFS4ERR_ACCESS is accepted here.
    check(res, NFS4ERR_ACCESS, "WRITE with stolen stateid")
