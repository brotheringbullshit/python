# mdf_extract.py

A dependency-free Python extractor for Alcohol 120% / DAEMON Tools **.mdf**
disc images (the kind paired with a **.mds** descriptor file).

The `.mds` is parsed for sessions and tracks (track mode, sector size, start
offset, length). The tool then reads the ISO 9660 filesystem inside a data
track, with Joliet and basic Rock Ridge name support, and extracts files to a
folder. Files are streamed in ~1 MiB chunks, so even a 700 MB image uses very
little memory.

## Usage

```sh
# Show image / track / volume information
python3 mdf_extract.py info "AGB ARCHIVE.mdf"

# List the root directory, or recurse through the whole disc
python3 mdf_extract.py list "AGB ARCHIVE.mdf"
python3 mdf_extract.py list "AGB ARCHIVE.mdf" -r -l

# Extract everything (default output: <image name>_extracted)
python3 mdf_extract.py extract "AGB ARCHIVE.mdf" -o ./extracted

# Extract one directory or one file, or a glob subset
python3 mdf_extract.py extract "AGB ARCHIVE.mdf" --path "/agb folder" -o ./out
python3 mdf_extract.py extract "AGB ARCHIVE.mdf" --path "/spongebobsquarepants.zip"
python3 mdf_extract.py extract "AGB ARCHIVE.mdf" --pattern "*/Schedule/*" -o ./out

# Preview without writing, or replace files from a previous run
python3 mdf_extract.py extract "AGB ARCHIVE.mdf" --dry-run
python3 mdf_extract.py extract "AGB ARCHIVE.mdf" -o ./out --overwrite

# Write a plain .iso (2048-byte sectors) that other tools can mount
python3 mdf_extract.py iso "AGB ARCHIVE.mdf" -o disc.iso
```

Useful flags: `-m/--mds` to specify the descriptor explicitly, `-t/--track` to
pick a track, `--no-joliet` to use plain 8.3 ISO names, `-q/--quiet` to suppress
per-file output.

If the `.mds` is missing, the tool tries to auto-detect the sector layout from
the image; a matching `.mds` is recommended.

## Notes on "AGB ARCHIVE.mdf"

* One session, one MODE1 track, 312,823 frames of 2448 bytes (2352 raw sector
  + 96 bytes subchannel), ISO 9660 + Joliet volume "AGB ARCHIVE".
* The filesystem contains 8,766 files and 226 directories (~600 MiB).
* The image is slightly truncated: `Sound/01- TITLE_XM.mp3` extends 244 sectors
  past the end of the MDF. The extractor recovers the available ~308 KiB and
  prints a warning instead of discarding the file. All other files extract
  cleanly (the 18 MiB ZIP passes an integrity check).
