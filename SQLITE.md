# GoldED+ SQLite3 (`.sq3`) Messagebase Support

GoldED+ supports native JAM-compatible SQLite3 messagebase storage (`"SQLITE"`, `.sq3` file extension) compatible with Husky (`smapi` / `hpt` / `sqpack` / `hptutil` / `hptconv`).

---

## 1. Prerequisites

SQLite3 **>= 3.37.0** development headers and library (`sqlite3.h` and `libsqlite3`) are required (`3.37.0+` is required for `STRICT` tables):

- **macOS**: Xcode Command Line Tools SDK includes SQLite3, or install via Homebrew:
  ```sh
  brew install sqlite
  ```
- **Debian / Ubuntu**:
  ```sh
  sudo apt-get install libsqlite3-dev
  ```
- **RHEL / Fedora**:
  ```sh
  sudo dnf install sqlite-devel
  ```

---

## 2. Building with SQLite3 Support

### CMake (`WITH_SQLITE`, enabled by default)

`WITH_SQLITE` defaults to `ON` in `CMakeLists.txt`:

- When SQLite3 `>= 3.37.0` is found, CMake defines `-DGMB_SQLITE` and links `libsqlite3` into `gmb3` and `golded`.
- If SQLite3 is missing or `< 3.37.0`, CMake prints a warning and builds cleanly without SQLite3 support.
- To explicitly disable SQLite3 support:
  ```sh
  cmake -B build -S . -DWITH_SQLITE=OFF
  ```
- If SQLite3 is installed in a non-standard prefix (e.g., Homebrew):
  ```sh
  cmake -B build -S . -DCMAKE_PREFIX_PATH="$(brew --prefix sqlite)"
  ```

### Legacy GNU Makefiles (`USE_SQLITE` / `GMB_NOSQLITE`)

`GNUmakef.def` defaults to `USE_SQLITE?=0` so legacy targets (DOS `djg`, OS/2 `emx`, BeOS `be`, etc.) do not require SQLite3.

- To enable SQLite3 support with GNU `make`:
  ```sh
  make USE_SQLITE=1
  ```
  This defines `-DGMB_SQLITE`, compiles `goldlib/gmb3/gmosq31.cpp`..`gmosq35.cpp`, and links `-lsqlite3` into `golded3`.
- To disable SQLite3 even when `USE_SQLITE=1` (or in custom builds), uncomment `#CPPFLAGS+=-DGMB_NOSQLITE` in `MSGBase.def` (avoid passing `CPPFLAGS+=...` on the `make` command line, as command-line variable assignments override the non-`override` `CPPFLAGS+=$(CFLAGS)` in `GNUmakef.def`).

---

## 3. Configuration (`golded.cfg` / `fidoconfig`)

### `AREADEF` in `golded.cfg`

Both `SQLite` and `Sq3` (case-insensitive) are accepted as the messagebase format in `AREADEF`. Specify the area path **without** the `.sq3` suffix (GoldED+ appends `.sq3` automatically, matching JAM path conventions):

```text
AREADEF NETMAIL         "Netmail"        0 Net   SQLite /path/to/msgbase/netmail        . (Loc)
AREADEF FIDOSOFT.HUSKY  "Husky Echo"     0 Echo  Sq3    /path/to/msgbase/fidosoft.husky . (Loc)
AREADEF LOCAL.TEST      "Local Test"     0 Local SQLite /path/to/msgbase/local.test     . (Loc)
```

### `AREAFILE Fidoconfig`

When reading Husky `fidoconfig`, GoldED+ recognizes both `-b Sqlite` and `-b Sq3` (case-insensitive):

```text
AREAFILE Fidoconfig /path/to/fidoconfig
```

With areas defined in `fidoconfig` as:

```text
NetmailArea  NETMAIL         /path/to/msgbase/netmail         -b Sq3
EchoArea     FIDOSOFT.HUSKY  /path/to/msgbase/fidosoft.husky  -b Sqlite
```

### Builds Without SQLite3

If GoldED+ is compiled without SQLite3 support (`-DWITH_SQLITE=OFF`, `USE_SQLITE=0`, or `-DGMB_NOSQLITE`), any `SQLITE` / `Sq3` areas in configuration files are skipped cleanly with a one-time warning rather than aborting startup.
