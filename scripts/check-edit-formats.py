#!/usr/bin/env python3
"""Partial-edit checks on real document formats through `cmvlt edit` (`make verify-edit-formats`;
macOS only, it uses textutil and QuickLook; not part of `make test`).

Markdown: byte-level edits compared against a Python model.
ZIP-based Office formats (docx, odt, xlsx, pptx): one part replaced by appending the new part and
a new central directory over the old one; checked with zipfile, `unzip -t`, textutil, QuickLook.
"""
import os, shutil, struct, subprocess, sys, zipfile, zlib, tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CMVLT = os.path.join(REPO, "target", "release", "cmvlt")
WORK = os.path.join(os.environ.get("CARGO_TARGET_DIR", os.path.join(REPO, "target")), "check-edit-formats")
VAULT = os.path.join(WORK, "vault")
STATE = os.path.join(WORK, "state.cbor")
ENV = dict(os.environ, CMV_PASSWORD="pw")
FAILURES = []


def cmvlt(*args, capture=False):
    r = subprocess.run([CMVLT, "-v", VAULT, "--state", STATE, *args], env=ENV, capture_output=True)
    if r.returncode != 0:
        raise SystemExit(f"cmvlt {' '.join(args)} failed: {r.stderr.decode()}")
    return r.stdout if capture else None


def get(path):
    return cmvlt("get", path, "-", capture=True)


def counts():
    blocks = sum(len(f) for _, _, f in os.walk(os.path.join(VAULT, "b")))
    pages = sum(len(f) for _, _, f in os.walk(os.path.join(VAULT, "o")))
    return blocks, pages


def local(name, data):
    p = os.path.join(WORK, name)
    with open(p, "wb") as f:
        f.write(data)
    return p


def check(cond, what):
    print(("   ✅ " if cond else "   ❌ ") + what)
    if not cond:
        FAILURES.append(what)


# ---------------------------------------------------------------- Markdown

def markdown_test():
    print("== Markdown")
    sections = []
    for i in range(3000):
        body = f"第 {i} 节的正文。This paragraph mixes 中文 and English, `code`, and **bold** text. " * 6
        sections.append(f"## Section {i}\n\n{body}\n\n- item a\n- item b\n\n")
    model = ("# 测试文档\n\n" + "".join(sections)).encode("utf-8")
    cmvlt("put", local("doc.md", model), "/doc.md")
    print(f"   uploaded {len(model):,} bytes, {counts()[0]} block(s)")

    def step(label, start, end, new):
        nonlocal model
        before = counts()
        if start == end == len(model):
            cmvlt("edit", "/doc.md", "--append", local("piece", new))
        elif start == end:
            cmvlt("edit", "/doc.md", "--insert", str(start), local("piece", new))
        elif not new:
            cmvlt("edit", "/doc.md", "--delete", str(start), str(end - start))
        else:
            cmvlt("edit", "/doc.md", "--replace", str(start), str(end), local("piece", new))
        model = model[:start] + new + model[end:]
        after = counts()
        got = get("/doc.md")
        check(got == model, f"{label}: read back byte for byte ({len(model):,} bytes; {after[0]-before[0]} new block(s), {after[1]-before[1]} new page(s))")
        check(got.decode("utf-8") is not None, f"{label}: still valid UTF-8")

    # Byte offsets of whole lines, found the way an editor would (by text, then encoded).
    # The replacement text is deliberately non-ASCII (CJK, emoji): edits land on multibyte boundaries.
    text = model.decode("utf-8")
    line = "## Section 1500\n"
    start = len(text[: text.index(line)].encode("utf-8"))
    step("replace a heading line (multibyte text)", start, start + len(line.encode()), "## Section 1500（已修改 ✏️）\n".encode("utf-8"))
    text = model.decode("utf-8")
    at = len(text[: text.index("## Section 11\n")].encode("utf-8"))
    step("insert a paragraph", at, at, "> 新插入的引用段落，含 emoji 🚀 与中文。\n\n".encode("utf-8"))
    text = model.decode("utf-8")
    s0 = text.index("## Section 2000\n")
    s1 = text.index("## Section 2001\n")
    a, b = len(text[:s0].encode("utf-8")), len(text[:s1].encode("utf-8"))
    step("delete a whole section", a, b, b"")
    step("append a section at the end", len(model), len(model), "## 附录\n\n追加的内容。\n".encode("utf-8"))


# ---------------------------------------------------------------- ZIP update

def zip_replace_entry(data, name, content):
    """Bytes [start, end) of `data` to replace, and what to put there, so that entry `name`
    holds `content`: the new entry and a new central directory go where the old directory
    was. Everything before stays (the old entry's bytes remain, unreferenced)."""
    eocd = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    assert eocd >= 0, "no end of central directory"
    (_, disk, cd_disk, n_disk, n_total, cd_size, cd_offset, comment_len) = struct.unpack("<IHHHHIIH", data[eocd : eocd + 22])
    assert 0xFFFFFFFF not in (cd_size, cd_offset) and 0xFFFF != n_total, "ZIP64 not handled here"
    comment = data[eocd + 22 : eocd + 22 + comment_len]
    entries, p = [], cd_offset
    for _ in range(n_total):
        fixed = data[p : p + 46]
        assert fixed[:4] == b"PK\x01\x02"
        n, e, c = struct.unpack("<HHH", fixed[28:34])
        entries.append((fixed, data[p + 46 : p + 46 + n], data[p + 46 + n : p + 46 + n + e + c]))
        p += 46 + n + e + c
    target = [i for i, (_, n, _) in enumerate(entries) if n == name.encode()]
    assert len(target) == 1, f"{name} not in the archive"
    fixed, n, rest = entries[target[0]]
    (sig, made, need, flags, method, mtime, mdate, crc, csize, usize, nlen, elen, clen, dstart, iattr, eattr, off) = struct.unpack(
        "<IHHHHHHIIIHHHHHII", fixed
    )
    comp = zlib.compressobj(9, zlib.DEFLATED, -15)
    packed = comp.compress(content) + comp.flush()
    crc = zlib.crc32(content) & 0xFFFFFFFF
    flags &= ~0x0008  # sizes are in the header, no data descriptor
    header = struct.pack("<IHHHHHIIIHH", 0x04034B50, need, flags, 8, mtime, mdate, crc, len(packed), len(content), len(n), 0) + n
    new_offset = cd_offset  # the new entry starts where the old directory started
    entries[target[0]] = (
        struct.pack("<IHHHHHHIIIHHHHHII", sig, made, need, flags, 8, mtime, mdate, crc, len(packed), len(content), nlen, 0, 0, dstart, iattr, eattr, new_offset),
        n,
        b"",
    )
    directory = b"".join(f + nm + r for f, nm, r in entries)
    body = header + packed
    eocd_new = struct.pack("<IHHHHIIH", 0x06054B50, disk, cd_disk, n_disk, n_total, len(directory), new_offset + len(body), len(comment)) + comment
    return cd_offset, len(data), body + directory + eocd_new


def ql_renders(path):
    out = tempfile.mkdtemp(dir=WORK)
    try:
        subprocess.run(["qlmanage", "-t", "-s", "400", "-o", out, path], capture_output=True, timeout=30)
    except subprocess.TimeoutExpired:
        pass  # a damaged file makes QuickLook hang instead of failing
    pngs = [f for f in os.listdir(out) if f.endswith(".png")]
    ok = bool(pngs) and os.path.getsize(os.path.join(out, pngs[0])) > 0
    shutil.rmtree(out)
    return ok


def textutil_text(path):
    r = subprocess.run(["textutil", "-convert", "txt", "-stdout", path], capture_output=True)
    return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None


def office_test(label, path, part, old_marker, new_marker, use_textutil):
    print(f"== {label}")
    original = open(path, "rb").read()
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        parts = {n: z.read(n) for n in names}
    check(ql_renders(path), "original: QuickLook renders it (control)")
    if use_textutil:
        check(old_marker in (textutil_text(path) or ""), "original: textutil reads the original text")
    vault_path = "/" + os.path.basename(path)
    cmvlt("put", path, vault_path)
    new_part = parts[part].replace(old_marker.encode(), new_marker.encode())
    assert new_part != parts[part], "marker not found in the part"
    start, end, tail = zip_replace_entry(original, part, new_part)
    before = counts()
    cmvlt("edit", vault_path, "--replace", str(start), str(end), local("tail", tail))
    after = counts()
    edited = get(vault_path)
    check(edited == original[:start] + tail, f"vault file = first {start:,} bytes of the original + new tail of {len(tail):,} bytes ({len(edited):,} bytes; {after[0]-before[0]} new block(s), {after[1]-before[1]} new page(s))")
    out = local("edited_" + os.path.basename(path), edited)
    with zipfile.ZipFile(out) as z:
        check(z.testzip() is None, "zipfile: every entry passes its CRC check")
        check(z.namelist() == names, "zipfile: entry list and order unchanged")
        check(z.read(part) == new_part, f"zipfile: {part} holds the new content")
        check(all(z.read(n) == parts[n] for n in names if n != part), "zipfile: the other entries are byte for byte unchanged")
    r = subprocess.run(["unzip", "-tq", out], capture_output=True)
    check(r.returncode == 0, "unzip -t: passes")
    if use_textutil:
        text = textutil_text(out) or ""
        check(new_marker in text and old_marker not in text, "textutil: reads the new content")
    check(ql_renders(out), "QuickLook: renders the edited file")


# ---------------------------------------------------------------- samples

def make_samples():
    # Non-ASCII body text is deliberate: the sample documents carry multibyte UTF-8.
    html = local("sample.html", ("<html><body><h1>CrymoVault</h1>" + "<p>ORIGINAL-MARKER 局部写入测试段落。</p>" * 200 + "</body></html>").encode())
    docx, odt = os.path.join(WORK, "report.docx"), os.path.join(WORK, "notes.odt")
    subprocess.run(["textutil", "-convert", "docx", html, "-output", docx], check=True)
    subprocess.run(["textutil", "-convert", "odt", html, "-output", odt], check=True)
    xlsx = os.path.join(WORK, "table.xlsx")
    rows = "".join(
        f'<row r="{r}"><c r="A{r}" t="inlineStr"><is><t>{"ORIGINAL-MARKER" if r == 5 else f"Row {r}"}</t></is></c><c r="B{r}"><v>{r * 3}</v></c></row>'
        for r in range(1, 501)
    )
    with zipfile.ZipFile(xlsx, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>')
        z.writestr("_rels/.rels", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        z.writestr("xl/workbook.xml", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>')
        z.writestr("xl/_rels/workbook.xml.rels", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>')
        z.writestr("xl/worksheets/sheet1.xml", f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{rows}</sheetData></worksheet>')
    pptx = os.path.join(WORK, "deck.pptx")
    P = "http://schemas.openxmlformats.org/presentationml/2006/main"
    A = "http://schemas.openxmlformats.org/drawingml/2006/main"
    R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    RT = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    PR = "http://schemas.openxmlformats.org/package/2006/relationships"
    tree = '<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>{}</p:spTree></p:cSld>'
    shape = '<p:sp><p:nvSpPr><p:cNvPr id="2" name="Title"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr><a:xfrm><a:off x="457200" y="457200"/><a:ext cx="8229600" cy="1600200"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang="en-US" sz="4400"/><a:t>ORIGINAL-MARKER slide title</a:t></a:r></a:p></p:txBody></p:sp>'
    theme = f'<a:theme xmlns:a="{A}" name="T"><a:themeElements><a:clrScheme name="C"><a:dk1><a:srgbClr val="000000"/></a:dk1><a:lt1><a:srgbClr val="FFFFFF"/></a:lt1><a:dk2><a:srgbClr val="1F497D"/></a:dk2><a:lt2><a:srgbClr val="EEECE1"/></a:lt2><a:accent1><a:srgbClr val="4F81BD"/></a:accent1><a:accent2><a:srgbClr val="C0504D"/></a:accent2><a:accent3><a:srgbClr val="9BBB59"/></a:accent3><a:accent4><a:srgbClr val="8064A2"/></a:accent4><a:accent5><a:srgbClr val="4BACC6"/></a:accent5><a:accent6><a:srgbClr val="F79646"/></a:accent6><a:hlink><a:srgbClr val="0000FF"/></a:hlink><a:folHlink><a:srgbClr val="800080"/></a:folHlink></a:clrScheme><a:fontScheme name="F"><a:majorFont><a:latin typeface="Calibri"/><a:ea typeface=""/><a:cs typeface=""/></a:majorFont><a:minorFont><a:latin typeface="Calibri"/><a:ea typeface=""/><a:cs typeface=""/></a:minorFont></a:fontScheme><a:fmtScheme name="M"><a:fillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:fillStyleLst><a:lnStyleLst><a:ln w="9525"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln><a:ln w="25400"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln><a:ln w="38100"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln></a:lnStyleLst><a:effectStyleLst><a:effectStyle><a:effectLst/></a:effectStyle><a:effectStyle><a:effectLst/></a:effectStyle><a:effectStyle><a:effectLst/></a:effectStyle></a:effectStyleLst><a:bgFillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"/></a:solidFill><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:bgFillStyleLst></a:fmtScheme></a:themeElements></a:theme>'
    with zipfile.ZipFile(pptx, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/><Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/><Override PartName="/ppt/slideLayouts/slideLayout1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml"/><Override PartName="/ppt/slideMasters/slideMaster1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml"/><Override PartName="/ppt/theme/theme1.xml" ContentType="application/vnd.openxmlformats-officedocument.theme+xml"/></Types>')
        z.writestr("_rels/.rels", f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="{PR}"><Relationship Id="rId1" Type="{RT}/officeDocument" Target="ppt/presentation.xml"/></Relationships>')
        z.writestr("ppt/presentation.xml", f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:presentation xmlns:a="{A}" xmlns:r="{R}" xmlns:p="{P}"><p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rId1"/></p:sldMasterIdLst><p:sldIdLst><p:sldId id="256" r:id="rId2"/></p:sldIdLst><p:sldSz cx="9144000" cy="6858000"/><p:notesSz cx="6858000" cy="9144000"/></p:presentation>')
        z.writestr("ppt/_rels/presentation.xml.rels", f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="{PR}"><Relationship Id="rId1" Type="{RT}/slideMaster" Target="slideMasters/slideMaster1.xml"/><Relationship Id="rId2" Type="{RT}/slide" Target="slides/slide1.xml"/><Relationship Id="rId3" Type="{RT}/theme" Target="theme/theme1.xml"/></Relationships>')
        z.writestr("ppt/slides/slide1.xml", f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:sld xmlns:a="{A}" xmlns:r="{R}" xmlns:p="{P}">' + tree.format(shape) + "</p:sld>")
        z.writestr("ppt/slides/_rels/slide1.xml.rels", f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="{PR}"><Relationship Id="rId1" Type="{RT}/slideLayout" Target="../slideLayouts/slideLayout1.xml"/></Relationships>')
        z.writestr("ppt/slideLayouts/slideLayout1.xml", f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:sldLayout xmlns:a="{A}" xmlns:r="{R}" xmlns:p="{P}">' + tree.format("") + "</p:sldLayout>")
        z.writestr("ppt/slideLayouts/_rels/slideLayout1.xml.rels", f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="{PR}"><Relationship Id="rId1" Type="{RT}/slideMaster" Target="../slideMasters/slideMaster1.xml"/></Relationships>')
        z.writestr("ppt/slideMasters/slideMaster1.xml", f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:sldMaster xmlns:a="{A}" xmlns:r="{R}" xmlns:p="{P}">' + tree.format("") + '<p:clrMap bg1="lt1" tx1="dk1" bg2="lt2" tx2="dk2" accent1="accent1" accent2="accent2" accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6" hlink="hlink" folHlink="folHlink"/><p:sldLayoutIdLst><p:sldLayoutId id="2147483649" r:id="rId1"/></p:sldLayoutIdLst></p:sldMaster>')
        z.writestr("ppt/slideMasters/_rels/slideMaster1.xml.rels", f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="{PR}"><Relationship Id="rId1" Type="{RT}/slideLayout" Target="../slideLayouts/slideLayout1.xml"/><Relationship Id="rId2" Type="{RT}/theme" Target="../theme/theme1.xml"/></Relationships>')
        z.writestr("ppt/theme/theme1.xml", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' + theme)
    return docx, odt, xlsx, pptx


def main():
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(VAULT)
    cmvlt("create")
    markdown_test()
    docx, odt, xlsx, pptx = make_samples()
    office_test("DOCX (made by textutil)", docx, "word/document.xml", "ORIGINAL-MARKER", "EDITED-已修改", True)
    office_test("ODT (made by textutil)", odt, "content.xml", "ORIGINAL-MARKER", "EDITED-已修改", True)
    office_test("XLSX (minimal, hand-written)", xlsx, "xl/worksheets/sheet1.xml", "ORIGINAL-MARKER", "EDITED-已修改", False)
    office_test("PPTX (minimal, hand-written)", pptx, "ppt/slides/slide1.xml", "ORIGINAL-MARKER", "EDITED-已修改", False)
    print()
    print("all passed" if not FAILURES else f"{len(FAILURES)} failed: " + "; ".join(FAILURES))
    shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(1 if FAILURES else 0)


main()
