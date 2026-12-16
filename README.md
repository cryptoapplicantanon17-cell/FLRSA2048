# FLRSA 2048 – Java Card implementation

This repository contains the **2048-bit version of FLRSA** for the JCOP J3R480 Java Card. It provides the version-specific Java source files that must be integrated into the two companion projects:

- **Host controller:** https://github.com/cryptoapplicantanon17-cell/FLRSAhost
- **Java Card applet project:** https://github.com/mbachkat/FLRSAonSmartCard

The host programs communicate with the applet through APDU commands. The host prepares and sends the RSA parameters; the modular calculations are performed by the applet on the Java Card.

> **Important:** `FLRSA2048` is not a standalone Gradle project. Clone the two companion repositories and copy the four source files from this repository into their corresponding source directories, as described below.

## 1. Repositories and workspace layout

Clone all three repositories side by side. For example:

```bash
mkdir FLRSA-workspace
cd FLRSA-workspace

git clone https://github.com/cryptoapplicantanon17-cell/FLRSA2048.git
git clone https://github.com/cryptoapplicantanon17-cell/FLRSAhost.git
git clone https://github.com/mbachkat/FLRSAonSmartCard.git
```

Expected workspace:

```text
FLRSA-workspace/
├── FLRSA2048/
│   ├── ComplexCalcApplet.java
│   ├── CalculateHost.java
│   ├── InitHost.java
│   ├── HostUtils.java
│   └── README.md
│
├── FLRSAhost/
│   ├── applet/
│   ├── host/
│   ├── libs/
│   ├── libs-sdks/
│   ├── build.gradle
│   ├── settings.gradle
│   └── ...
│
└── FLRSAonSmartCard/
    ├── applet/
    ├── ...
    └── ...
```

The exact contents of the companion repositories may evolve. The source-directory paths below follow the Gradle layout and package declarations used by the projects.

## 2. Back up the original source files

Before replacing anything, make a copy of the original files in a directory **outside** the `JCMATHLIB` project tree and outside the Gradle source directories.

For example:

```text
FLRSA-workspace/
└── FLRSA-backup-before-2048/
```

Do not create the backup directory inside `JCMATHLIB` or inside a source tree used by the build. This can cause unwanted files to be picked up during compilation.

Keep the backup until the 2048-bit applet and both host programs have been built and tested successfully.

## 3. Install the 2048-bit applet source

Copy the applet source file from `FLRSA2048`:

```text
FLRSA2048/ComplexCalcApplet.java
```

into the Java Card applet source directory in the `FLRSAonSmartCard` project, preserving the Java package structure:

```text
FLRSAonSmartCard/applet/src/main/java/opencrypto/jcmathlib/ComplexCalcApplet.java
```

If the existing applet project uses a different source root, locate the existing `ComplexCalcApplet.java` and replace that file in place. The package declaration at the beginning of the 2048 source is:

```java
package opencrypto.jcmathlib;
```

Therefore, the file must remain in the `opencrypto/jcmathlib` package.

The 2048 implementation uses a 256-byte RSA modulus (2048 bits) and splits large APDU data transfers into 128-byte fragments. This fragmentation is important: the APDU transfer strategy used for the 1024-bit version cannot simply be assumed to work unchanged for 2048 bits.

## 4. Install the 2048-bit Host source files

The Host project declares its Java source root as:

```text
FLRSAhost/host/src/main/
```

The four Java source files in this repository belong to the package `opencrypto.jcmathlib`. Copy the three Host files into:

```text
FLRSAhost/host/src/main/opencrypto/jcmathlib/
```

Copy these files:

| Source in `FLRSA2048` | Destination in `FLRSAhost` |
|---|---|
| `CalculateHost.java` | `host/src/main/opencrypto/jcmathlib/CalculateHost.java` |
| `InitHost.java` | `host/src/main/opencrypto/jcmathlib/InitHost.java` |
| `HostUtils.java` | `host/src/main/opencrypto/jcmathlib/HostUtils.java` |

Create the `opencrypto/jcmathlib` directories if they do not already exist. Replace files with the same names, rather than leaving duplicate 1024-bit and 2048-bit classes in the same package.

The resulting Host source layout should include:

```text
FLRSAhost/
└── host/
    └── src/
        └── main/
            └── opencrypto/
                └── jcmathlib/
                    ├── CalculateHost.java
                    ├── InitHost.java
                    └── HostUtils.java
```

Do not copy `ComplexCalcApplet.java` into the Host source directory. It belongs to the Java Card applet project.

## 5. Build the Java Card applet

Use the Java Card SDK and build procedure configured by the `FLRSAonSmartCard` project. Make sure its Gradle configuration, Java Card SDK and required submodules/libraries are available before building.

From the root of `FLRSAonSmartCard`, use the build task configured by that project. In projects using the standard JavaCard Gradle template, this is commonly:

```bash
./gradlew buildJavaCard --info --rerun-tasks
```



The Host repository README identifies the generated CAP file as:

```text
FLRSAonSmartCard/applet/build/javacard/TestPoc.cap
```

Check the actual build output if the project configuration uses a different CAP filename or output directory. Do not rename a CAP file blindly: use the CAP generated for the applet you have just compiled.

### Applet build checks

Before installing the CAP file, verify that:

- the 2048-bit `ComplexCalcApplet.java` was compiled, not the previous 1024-bit source;
- the applet package and AID are the ones expected by the Host programs;
- the generated CAP file is present;
- the build completed without Java Card conversion errors.

## 6. Install the CAP file on the JCOP card

Install and configure **GlobalPlatformPro** as described by the FLRSAhost project.

Connect the JCOP J3R480 card through a compatible PC/SC reader. Copy the generated CAP file to the GlobalPlatformPro working directory, for example:

```text
GlobalPlatformPro/tool/target/TestPoc.cap
```

Open a terminal in the GlobalPlatformPro directory.

If an older FLRSA applet/package is already installed, the FLRSAhost README gives this deletion command:

```bash
java -jar gp.jar -key default -delete 4A434D6174684C6962 -f
```

Then install the newly built CAP:

```bash
java -jar gp.jar -key default -install TestPoc.cap
```

**Card security warning:** `-key default` is only appropriate if the card's GlobalPlatform keys are actually the default transport keys. Use the correct keys and security settings for your card. Do not assume that the default key works on every JCOP card. Deleting a package also removes the associated applet instances; verify the target AID before deletion.

## 7. Run the Host initialization program

After the applet has been installed, return to the `FLRSAhost` project.

The Host Gradle configuration defines a `runInit` task whose main class is:

```text
opencrypto.jcmathlib.InitHost
```

Run it from the `FLRSAhost` project root:

```bash
gradle runInit
```

If the repository's Gradle wrapper is available, prefer it:

```bash
./gradlew runInit
```


This program establishes communication with the card and sends the initialization parameters required by the 2048-bit implementation. Keep the card connected and make sure no other application is holding the reader.

## 8. Run the Host calculation program

Once initialization has completed, run the calculation task:

```bash
gradle runCalc
```

Or, using the wrapper:

```bash
./gradlew runCalc
```

The task launches:

```text
opencrypto.jcmathlib.CalculateHost
```

It sends the calculation input to the applet, handles the fragmented 2048-bit APDU exchanges and retrieves the result. The FLRSAhost README advises retrying the calculation command several times if necessary.

Run initialization before calculation when starting a fresh card session or whenever the applet's stored parameters need to be initialized again.

## 9. Execution sequence – quick reference

The complete procedure is:

1. Clone `FLRSA2048`, `FLRSAhost` and `FLRSAonSmartCard`.
2. Back up the original Java source files outside the project source trees.
3. Replace `ComplexCalcApplet.java` in the Java Card applet project.
4. Replace `CalculateHost.java`, `InitHost.java` and `HostUtils.java` in `FLRSAhost/host/src/main/opencrypto/jcmathlib/`.
5. Build the Java Card applet and generate `TestPoc.cap`.
6. Copy the CAP file to the GlobalPlatformPro working directory.
7. Install the CAP on the JCOP card.
8. Run `:host:runInit`.
9. Run `:host:runCalc` (retry if required by the project instructions).

## 10. Troubleshooting

| Symptom | Checks |
|---|---|
| No card or reader detected | Check the PC/SC reader, card insertion and that no other process is using the reader. |
| GlobalPlatform authentication fails | Check the card's actual transport keys and the `-key` option. The `default` key is not universal. |
| Applet installation fails | Check the CAP file, card Java Card compatibility, available memory, package/AID and GlobalPlatform security settings. |
| Host cannot select the applet | Check that the AID used by the Host exactly matches the installed applet instance AID. |
| APDU length or transfer errors | Confirm that all 2048-bit source files were copied. The 2048-bit implementation uses 256-byte values and 128-byte fragments. |
| `InitHost` or `CalculateHost` class not found | Check the `host/src/main/opencrypto/jcmathlib/` paths and the `package opencrypto.jcmathlib;` declarations. |
| Gradle task not found | Run `gradle tasks` or `./gradlew tasks` and inspect the task names exposed by the checked-out `FLRSAhost` version. The checked-in build file registers `runInit` and `runCalc` in the `host` module. |
| Compilation errors after copying | Check for duplicate old/new Java classes, incorrect package paths, missing dependencies and accidental backup files inside source directories. |

## 11. Important compatibility note: AID

The Host README describes the applet AID as:

```text
4A434D6174684C6962
```

However, the 2048-bit `InitHost.java` and `CalculateHost.java` source files declare:

```text
4A434D6174684C69625554
```

These values are **not identical**. Before deployment, verify the applet instance AID configured in the Java Card project and make the Host constants and installation configuration consistent with it. An AID mismatch prevents the Host from selecting the applet even if installation and compilation succeeded.

Also verify the package AID separately from the applet instance AID where the build/install configuration distinguishes them. Do not change AIDs without checking the CAP metadata and the applet project's configuration.

## 12. Scope and implementation notes

- Target implementation: FLRSA 2048-bit version, intended for the JCOP J3R480 card.
- RSA modulus size in the Host and applet sources: 2048 bits (256 bytes).
- APDU data fragmentation: 128-byte blocks for 256-byte values.
- Host entry points: `InitHost` and `CalculateHost`.
- Applet entry point: `ComplexCalcApplet`.
- Communication: Java Smart Card I/O / APDU exchanges with the Java Card applet.

This README describes the integration procedure for the source files currently published in `FLRSA2048` and the companion repository instructions. Check the companion repositories for changes to their Gradle tasks, SDK configuration, AIDs or output filenames before repeating the procedure with a later revision.

---

## 💛 Support Independent Research

This project is developed as independent research, outside of any institutional lab or funded program. If it has been useful to you, sparked your curiosity, or you simply feel like supporting independent research, a small contribution via PayPal is welcome and genuinely appreciated:

**PayPal:** [mbachkat@gmail.com](https://paypal.me/mbachkat@gmail.com)

No pressure at all — this project stays free and open either way. But if you feel some enthusiasm about this work, that's exactly the kind of thing a coffee (or more) helps keep going. 🙏
