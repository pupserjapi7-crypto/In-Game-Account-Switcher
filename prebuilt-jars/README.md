# Pre-built JARs

These JARs are built from the source in this repository (`9.1.0-SNAPSHOT`) and include:

- Access Token login ("Add" -> "Access Token", with optional refresh token and JSON snippet support)
- Automatic refresh token renewal in the background
- Updated UI and error messages for all versions

Every version has a Fabric, Forge and NeoForge build.

## Active versions

| Minecraft | Files |
| --- | --- |
| 26.4 | `IAS-9.1.0-SNAPSHOT+26.4-fabric.jar`, `IAS-9.1.0-SNAPSHOT+26.4-forge.jar`, `IAS-9.1.0-SNAPSHOT+26.4-neoforge.jar` |
| 26.3 | `IAS-9.1.0-SNAPSHOT+26.3-fabric.jar`, `IAS-9.1.0-SNAPSHOT+26.3-forge.jar`, `IAS-9.1.0-SNAPSHOT+26.3-neoforge.jar` |
| 26.2 | `IAS-9.1.0-SNAPSHOT+26.2-fabric.jar`, `IAS-9.1.0-SNAPSHOT+26.2-forge.jar`, `IAS-9.1.0-SNAPSHOT+26.2-neoforge.jar` |
| 1.21.11 | `IAS-9.1.0-SNAPSHOT+1.21.11-fabric.jar`, `IAS-9.1.0-SNAPSHOT+1.21.11-forge.jar`, `IAS-9.1.0-SNAPSHOT+1.21.11-neoforge.jar` |
| 1.21.1 | `IAS-9.1.0-SNAPSHOT+1.21.1-fabric.jar`, `IAS-9.1.0-SNAPSHOT+1.21.1-forge.jar`, `IAS-9.1.0-SNAPSHOT+1.21.1-neoforge.jar` |

## Legacy versions

| Minecraft | Files |
| --- | --- |
| 26.1.2 | `IAS-9.1.0-SNAPSHOT+26.1.2-fabric.jar`, `IAS-9.1.0-SNAPSHOT+26.1.2-forge.jar`, `IAS-9.1.0-SNAPSHOT+26.1.2-neoforge.jar` |
| 1.21.10 | `IAS-9.1.0-SNAPSHOT+1.21.10-fabric.jar`, `IAS-9.1.0-SNAPSHOT+1.21.10-forge.jar`, `IAS-9.1.0-SNAPSHOT+1.21.10-neoforge.jar` |
| 1.21.8 | `IAS-9.1.0-SNAPSHOT+1.21.8-fabric.jar`, `IAS-9.1.0-SNAPSHOT+1.21.8-forge.jar`, `IAS-9.1.0-SNAPSHOT+1.21.8-neoforge.jar` |
| 1.21.5 | `IAS-9.1.0-SNAPSHOT+1.21.5-fabric.jar`, `IAS-9.1.0-SNAPSHOT+1.21.5-forge.jar`, `IAS-9.1.0-SNAPSHOT+1.21.5-neoforge.jar` |
| 1.21.4 | `IAS-9.1.0-SNAPSHOT+1.21.4-fabric.jar`, `IAS-9.1.0-SNAPSHOT+1.21.4-forge.jar`, `IAS-9.1.0-SNAPSHOT+1.21.4-neoforge.jar` |

Put the JAR for your Minecraft version and mod loader into your `mods` folder.
Fabric also needs Fabric API.

Older versions (1.18.2 - 1.21.3) are not pre-built here, but their source is in
`src/_legacy/` and can be built with Gradle.

## Build from source

```
./gradlew assemble
```

The JARs are written to `build/libs/`.
