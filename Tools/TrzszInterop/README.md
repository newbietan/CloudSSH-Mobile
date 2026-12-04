# trzsz interoperability checks

This optional fixture uses the MIT-licensed [trzsz-go v1.2.0](https://pkg.go.dev/github.com/trzsz/trzsz-go@v1.2.0/trzsz). It is independent of the production App build. Go 1.25 or later is required.

```sh
./Tools/TrzszInterop/check.sh host
./Tools/TrzszInterop/check.sh tmux
./Tools/TrzszInterop/check.sh native
./Tools/TrzszInterop/check.sh native-simulator
./Tools/TrzszInterop/check.sh simulator
./Tools/TrzszInterop/check.sh device-build
```

The host checks run the official `trz` and `tsz` peers on a private PTY and verify exact upload and download bytes, cancellation, partial-file removal, and subsequent shell output. The tmux variant additionally needs `tmux` on your path or specified as `TRZSZ_TEST_TMUX`.

Both simulator checks build a separate SwiftUI fixture on Apple Silicon with Xcode, start a temporary iPhone 17e simulator on the installed SDK runtime, and compare 96,015 bytes in each direction over a loopback relay. The `native-simulator` check uses the App's Swift parser and private iOS staging. The `simulator` and `device-build` checks retain the independent Go engine interoperability baseline. A physical-device run requires separate signing and installation. Set `CLOUDSSH_TRZSZ_KEEP_BUILD=1` to keep a fixture build under the repository's ignored `DerivedData` directory.

The native variant compiles the App's Swift protocol code and runs upload, download, cancellation and missing-file cases against the pinned Go peers. Set `TRZSZ_TEST_TMUX` to repeat these cases inside tmux. Local parser fixtures also cover excess file count, nested names, file and frame size limits, and a checksum mismatch. All fixture paths and files are generated under temporary directories.

The App uses a native Files picker, one regular file per transfer, a 500 MiB ceiling, bounded decoded frames, private staging and a scoped SSH writer. The terminal choice asks for an upload or one explicit remote file path before the transfer starts. This first integration uses the plain base64 line protocol with compatible POSIX shells. Directory, tunnel, binary, overwrite and resume modes are separate compatibility work.
