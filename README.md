# Seele

Build with the installed nightly Rust toolchain:

```powershell
cargo build --release
```

In the Lunaria checkout run:

```powershell
dotnet run --project Source/Lunaria.SdkServer -- --export-sdk-key
```

Copy the exported `Source/Lunaria.SdkServer/sdk-keys/seele_sdk_public_key.txt`
beside `target/release/seele.dll`. Keep both files together when loading the DLL.
The file is a Base64 DER P-256 public key, the SDK private key stays on the server.
Changing the server private key requires exporting and distributing its new public key.

The DLL replaces the account/configuration and localization server-key,
redirects SDK bases and HTTP URLs to `http://127.0.0.1:10010`, and writes UE logs to
`ue_log.txt`.
