# Pre-built JARs

These JARs are built from the source in this repository (`9.1.0-SNAPSHOT`) and include:

- Access Token login ("Add" -> "Access Token", with optional refresh token and JSON snippet support)
- Automatic refresh token renewal in the background
- Updated UI and error messages for all versions

## Supported / active versions (Fabric, Forge, NeoForge)

| Minecraft | Loader | File |
| --- | --- | --- |
| 26.4 | Fabric | `IAS-9.1.0-SNAPSHOT+26.4-fabric.jar` |
| 26.4 | Forge | `IAS-9.1.0-SNAPSHOT+26.4-forge.jar` |
| 26.4 | NeoForge | `IAS-9.1.0-SNAPSHOT+26.4-neoforge.jar` |
| 26.3 | Fabric | `IAS-9.1.0-SNAPSHOT+26.3-fabric.jar` |
| 26.3 | Forge | `IAS-9.1.0-SNAPSHOT+26.3-forge.jar` |
| 26.3 | NeoForge | `IAS-9.1.0-SNAPSHOT+26.3-neoforge.jar` |
| 26.2 | Fabric | `IAS-9.1.0-SNAPSHOT+26.2-fabric.jar` |
| 26.2 | Forge | `IAS-9.1.0-SNAPSHOT+26.2-forge.jar` |
| 26.2 | NeoForge | `IAS-9.1.0-SNAPSHOT+26.2-neoforge.jar` |
| 1.21.11 | Fabric | `IAS-9.1.0-SNAPSHOT+1.21.11-fabric.jar` |
| 1.21.11 | Forge | `IAS-9.1.0-SNAPSHOT+1.21.11-forge.jar` |
| 1.21.11 | NeoForge | `IAS-9.1.0-SNAPSHOT+1.21.11-neoforge.jar` |
| 1.21.1 | Fabric | `IAS-9.1.0-SNAPSHOT+1.21.1-fabric.jar` |
| 1.21.1 | Forge | `IAS-9.1.0-SNAPSHOT+1.21.1-forge.jar` |
| 1.21.1 | NeoForge | `IAS-9.1.0-SNAPSHOT+1.21.1-neoforge.jar` |

Put the JAR for your Minecraft version and mod loader into your `mods` folder.
Fabric also needs Fabric API.

## Build from source

```
./gradlew assemble
```

The JARs are written to `build/libs/`.
