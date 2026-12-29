# x86-64-to-c

A static recompiler prototype: lifts the functions of a Linux x86-64 shared library to C, compiles that C for ARM64 and runs it with a small runtime
(`runtime/`: files, threads, formatting, C++ exceptions, image loading). Every step is compared against the original code in Unicorn.

It reached the point where a 2022 Unity player's 407 constructors and its main function behave identically in the test harness, up to loading Mono.
It was then set aside for a simpler route (see [nx-unity](https://github.com/dxmxlxtxxn/nx-unity)), so treat it as research code. **No translated code or binaries are included, and code
generated from someone else's program must not be published.**

- `lifter.py`, `liftall.py`, `build_image.py`: translation and build
- `imports.py`, `extras.py`, `ehinfo.py`, `imgpack.py`: import bridges, extra entry points, exception tables, data image
- `difftest*.py`, `ctortest.py`, `cfitest.py`, `imgtest.py`, `bridge_unit.py`: differential tests
- `fsmodel.py`, `thrmodel.py`, `uwmodel.py`, `testimports.py`, `vfs.py`: independent reference models

Needs Python 3 with pyelftools, capstone, unicorn and keystone, plus devkitA64.

MIT license.
