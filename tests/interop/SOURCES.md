# External test vectors (copied unmodified)

| Directory | Source | Commit | License |
|---|---|---|---|
| wycheproof/ | https://github.com/C2SP/wycheproof testvectors_v1/ed25519_test.json | 65ca494727a52944c204441c860b039e6786b99b | Apache-2.0 (wycheproof/LICENSE) |
| gowebpki_jcs/ | https://github.com/gowebpki/jcs testdata/input, testdata/output | 7d24017834028a80af75c290d5b122d6346dc76b | Apache-2.0 (gowebpki_jcs/LICENSE) |

Not copied, fetched by the CI at this commit and run by `tests/run_suite.py`:

| Suite | Source | Commit | License |
|---|---|---|---|
| Adversarial Execution Evidence, `suiteRevision` 32 (288 vectors) | https://github.com/probityai/agent-evidence-vectors `vectors/` | 8089b1e6b0206152ed2cacd9cc17bb10807a588d (tag v0.41.0) | Apache-2.0 (the repository's LICENSE, read on 2026-12-29; no NOTICE file at the root or in `vectors/`) |

SHA-256 of its `MANIFEST.json`: `5f828f57e4e6845a48d802ae6c9a32d3365b092aa7d23969a2daa7438ac7f368`; the manifest's
`corpusDigest`, recomputed over the statements on every run: `bf3e5befd71640757ff1b3f0af63507364b823b5e3f9059678f72f64a46e11c1`.

SHA-256 of each file:

```
e503b6d71d1afa595b1c74b1016445c944cd89f90418066b23de1aeda7d17563  ./gowebpki_jcs/input/arrays.json
fcbcf165908dd18a9e49f7ff27810176db8e9f63b4352213741664245224f8aa  ./gowebpki_jcs/input/false.json
03676a951cd8753ac62589f72eb2105cc782c33425418cfe1d517c111f6e5d5a  ./gowebpki_jcs/input/french.json
74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b  ./gowebpki_jcs/input/null.json
68188bbc1b1b629c8bc394c5a0965439dba7752d5be439f03398f74ab160814b  ./gowebpki_jcs/input/simpleString.json
d66893805be1784116af50af3110d08766c70a6b4aad93374723f72346e7aaa6  ./gowebpki_jcs/input/structures.json
b5bea41b6c623f7c09f1bf24dcae58ebab3c0cdd90ad966bc43a45b44867e12b  ./gowebpki_jcs/input/true.json
4621864e014d4a805a563f55b9ea20aba4a2d2dc09c7394f625496998c00702c  ./gowebpki_jcs/input/unicode.json
c4a041b503d6bc236036ef44db4dac499272f60fc22c40dc3b7a54870ba6f1c3  ./gowebpki_jcs/input/values.json
a3a905266bd4a49a969274ea69baa14ee0c4af0ead926d6fa2b7612b4af75387  ./gowebpki_jcs/input/weird.json
cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30  ./gowebpki_jcs/LICENSE
099601b171cafed97c333f8878d68e7f8c8f795412adb34b2fdcf0e7c7beac42  ./gowebpki_jcs/output/arrays.json
fcbcf165908dd18a9e49f7ff27810176db8e9f63b4352213741664245224f8aa  ./gowebpki_jcs/output/false.json
d99d0ebdcb0033cb858cfa830ae46bc0fb3309413b271f1da828c89901a27ed5  ./gowebpki_jcs/output/french.json
74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b  ./gowebpki_jcs/output/null.json
a64a9d392b30235e5a384d1aa7faf3bba8d55342246309355f38b79781845029  ./gowebpki_jcs/output/simpleString.json
605f65004ec2db7692522a0852c22f1c989e036d547e88963d1a3143cf3195d5  ./gowebpki_jcs/output/structures.json
b5bea41b6c623f7c09f1bf24dcae58ebab3c0cdd90ad966bc43a45b44867e12b  ./gowebpki_jcs/output/true.json
0d99aad92a125196ff887876643fd3206786a84ddce2cee52ba4ad256d2381d3  ./gowebpki_jcs/output/unicode.json
2d5e01a318d0f0879ab568c4be289c8b1f64ef8921a53c6277d5e069978baacb  ./gowebpki_jcs/output/values.json
6af595a9aa80110b964b4de3f82a05fa6ae7423005019bacfa2620dddc4e94d1  ./gowebpki_jcs/output/weird.json
ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3  ./wycheproof/ed25519_test.json
58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd  ./wycheproof/LICENSE
```
