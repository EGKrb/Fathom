"""NoVmp on images whose code is not in the file (packed): no crash, and a message that says so.

    python tests/packed_image_test.py <NoVmp.exe | NoVmp32.exe> x64|x86

The image is built here: .text is executable with no data in the file, as a packer leaves it, and .pack holds a
`jmp` into it. The file bytes at (rva - .text's rva), unrelated to .text, read as `push imm32; call rel32`: NoVmp took
them for a VM entry, then disassembled a null pointer (issue #1).
"""
import os
import struct
import subprocess
import sys
import tempfile

TEXT, PACK, RAW, SIZE = 0x1000, 0x10000, 0x400, 0x1000
FAKE = 0x800  # file offset of the false VMENTER, read for rva TEXT + FAKE


def image(x64):
    opt = struct.pack("<HBBIIIII", 0x20B if x64 else 0x10B, 14, 0, SIZE, 0, 0, PACK, TEXT)
    opt += struct.pack("<Q", 0x140000000) if x64 else struct.pack("<II", PACK, 0x400000)
    opt += struct.pack("<IIHHHHHHIIIIHH", 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, PACK + SIZE, RAW, 0, 3, 0)
    opt += struct.pack("<QQQQ" if x64 else "<IIII", 0x100000, 0x1000, 0x100000, 0x1000) + struct.pack("<II", 0, 16)
    opt += bytes(16 * 8)
    coff = struct.pack("<HHIIIHH", 0x8664 if x64 else 0x14C, 2, 0, 0, 0, len(opt), 0x22 if x64 else 0x102)

    def section(name, rva, vsize, raw, rawsize):
        return struct.pack("<8sIIIIIIHHI", name, vsize, rva, rawsize, raw, 0, 0, 0, 0, 0x60000020)

    head = b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", 0x40) + b"PE\0\0" + coff + opt
    head += section(b".text", TEXT, 0xE000, 0, 0) + section(b".pack", PACK, SIZE, RAW, SIZE)
    data = bytearray(head.ljust(RAW, b"\0") + b"\xCC" * SIZE)
    data[RAW:RAW + 5] = b"\xE9" + struct.pack("<i", TEXT + FAKE - (PACK + 5))
    data[FAKE:FAKE + 10] = b"\x68\x11\x22\x33\x44\xE8\x00\x00\x00\x00"
    return bytes(data)


def main():
    exe, x64 = os.path.abspath(sys.argv[1]), sys.argv[2] == "x64"
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "packed.exe")
        with open(path, "wb") as f:
            f.write(image(x64))
        for args, expected in (([], "looks packed"), (["-vms", f"{TEXT + FAKE:x}"], "No code in the file at RVA 0x1800")):
            r = subprocess.run([exe, path] + args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, timeout=120)
            out = r.stdout.decode("utf-8", "replace")
            if r.returncode != 0 or expected not in out:
                sys.exit(f"{args}: exit code {r.returncode & 0xFFFFFFFF:#x}, \"{expected}\" expected\n{out}")
            print(f"{args or 'discovery'}: ok")


if __name__ == "__main__":
    main()
