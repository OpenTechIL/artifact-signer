# Legal Research: Copyright Signing of Artifacts (Israel)

**Prepared for:** sign-artifacts project (owner: Yehuda Korotkin, Israel)
**Date:** 2026-11-03

> **Disclaimer:** This is background research for a software team. It is **not legal advice** and does not create an attorney–client relationship. English translations of Israeli statutes are unofficial, and only the Hebrew text published in Reshumot (רשומות) is binding. Section numbers were checked against the ACUM English translation (last updated 2008) and secondary sources. Before relying on any point in a dispute, check the current consolidated text (Nevo / Knesset) with an Israeli IP lawyer.

---

## 1. Copyright Act 2007 (חוק זכות יוצרים, התשס"ח-2007)

### 1.1 Copyright arises automatically
- Copyright subsists in an original work once it is fixed. No registration (רישום) or formality is needed. There is no copyright registry in Israel. Israel is a member of the Berne Convention, which forbids formalities.
- The first owner is the author (יוצר), unless the work was made by an employee for the employer (section 33 onward).
- **Consequence for the tool:** signing does **not create** rights. It creates **evidence** of rights and puts recipients **on notice**.

### 1.2 What a © notice and an embedded author name add
| Benefit | Provision |
|---|---|
| **Presumption of authorship and ownership (חזקת יוצר ובעלות).** If a person's name "appears on the work in the usual manner (באופן המקובל) as the author," that person is presumed to be the author **and** the copyright owner unless proved otherwise. This applies in civil and criminal proceedings. A pseudonym also qualifies if its owner's identity is publicly known. | **s. 64(1)** |
| **Defeats the "innocent infringer" defense (מפר תמים).** No compensation is owed if the infringer "did not know or could not have known" that copyright subsists. A visible notice plus embedded metadata makes this defense very hard to raise. | **s. 58** |
| **Statutory damages (פיצויים ללא הוכחת נזק).** The court may award up to **NIS 100,000 per infringement** without proof of damage. Factors include scope, duration, severity, the defendant's benefit and **good faith (תום לב)**. A notice weighs against good faith. A "set of activities" counts as a single infringement. | **s. 56(a)–(c)** |
| Amendment No. 5 (in force Jan 2019) exempts certain **non-commercial** uses of artistic works, including **photos**, from statutory damages. The exemption also covers small non-profits (annual turnover < NIS 1.2M). | Amendment 5, 2019 |
| Infringement is a civil wrong (עוולה אזרחית) under the Torts Ordinance. | **s. 52** |
| An injunction (צו מניעה) is granted unless there are reasons not to. | **s. 53** |
| Criminal offences for commercial-scale infringement, with up to 5 years' imprisonment. | **ss. 61–62** |

WIPO Lex records that a paragraph (4) was added to s. 64 in 2011. The 2008 translation predates it, so check the current text.

### 1.3 Moral rights (זכות מוסרית), ss. 45–46, 50, 55
- **s. 45:** Authors of artistic, dramatic, musical and literary works have moral rights for the whole copyright term. Computer programs are **excluded**. The right is personal, cannot be transferred, and stays with the author even after the copyright is assigned.
- **s. 46:** The author has two rights:
  1. **Attribution (זכות הייחוס):** to have the author's name identified with the work "to the extent and in the manner suitable in the circumstances."
  2. **Integrity (זכות השלמות):** no distortion, mutilation or modification that harms the author's honor or reputation.
- **s. 50(b):** Under the integrity right, an act is not an infringement if it was reasonable in the circumstances.
- **s. 55:** The author sues for moral-rights infringement. After the author's death, relatives may sue.
- s. 56 statutory damages also apply to moral-rights infringement.
- **Relevance:** cropping out or removing the visible notice, or the author's name, from an image or text can infringe the **attribution right** on its own terms.

Sources: [ACUM English translation](https://acum.org.il/en/israeli-copyright-law/) · [WIPO Lex – Israel Copyright Act](https://www.wipo.int/wipolex/en/legislation/details/5016) · [Mondaq – Moral rights in Israel](https://www.mondaq.com/copyright/771242/moral-rights-in-israel) · [Mondaq – Amendment No. 5 (2019)](https://www.mondaq.com/copyright/770562/copyright-law-amendment-no-5-2019) · [Calcalist on s. 56](https://www.calcalist.co.il/articles/0,7340,L-3794190,00.html)

---

## 2. Electronic Signature Law 2001 (חוק חתימה אלקטרונית, התשס"א-2001)

### 2.1 Three tiers of signature
| Tier | Hebrew | Requirements | Legal effect |
|---|---|---|---|
| Electronic signature | חתימה אלקטרונית | Any electronic data attached to or associated with a message | Admissible. The court decides the weight. |
| **Secure** electronic signature | חתימה אלקטרונית **מאובטחת** | (1) unique to the holder of the signing device; (2) enables prima facie identification of the holder; (3) created with a signing device under the holder's **sole control**; (4) any change to the message after signing can be detected | **s. 3:** admissible in any legal proceeding and **prima facie evidence (ראיה לכאורה)** that the signature is the holder's and that the message is the one the holder signed |
| **Certified** electronic signature | חתימה אלקטרונית **מאושרת** | A secure signature backed by a certificate from a **registered certification authority (גורם מאשר רשום)**, supervised by the Registrar at the Ministry of Justice | **Presumed to be secure** (s. 4 as commonly cited). It meets statutory signature requirements, for example in filings with courts and government. A 2018 amendment widened where secure, non-certified signatures are accepted. |

### 2.2 Weight of a self-generated Ed25519 signature
- Criteria (1), (3) and (4) are met technically: the key is unique, the private key is held only by the owner, and any tampering breaks verification.
- Criterion (2), **identification**, is the weak point. Nothing third-party links a raw public key to Yehuda Korotkin. To strengthen the link, publish the public key and its fingerprint early, in several independent places the owner controls: a personal website, GitHub, social profiles, and optionally a Keyoxide/OpenPGP proof. Record the date each was published.
- **Realistic assessment:** a self-generated signature is admissible evidence. It **may** qualify as "secure" (s. 3 presumption) if the key-to-identity link is proven, but this has not been tested in court. In any case it is strong technical evidence that a file is **unaltered** and was signed with a specific key.
- **What it does not prove:** **when** the work was created, or that the signer is the **author**. Anyone can sign someone else's work. Copyright authorship is proven by other evidence, and the s. 64 presumption comes from the name on the work, not from the cryptographic signature.

### 2.3 Is a certified signature from an Israeli CA worth it?
- **Not for this use case.** Copyright has no "signature requirement" that a certified signature would satisfy. A certified certificate (e.g., from a registered CA such as ComSign or Personal-ID) mainly helps with transactional and government filings.
- It costs money, needs renewal, and usually depends on a smart card or token, which is a poor fit for an automated CLI.
- **Optional future feature:** support signing PDFs with an X.509/PKCS#12 certificate (PAdES). Users who own a certified certificate could then use it. Ed25519 should remain the default.

Sources: [law.co.il – CA liability under the Israeli E-Signature Law (Ravia)](https://www.law.co.il/en/articles/2001/03/26/the_liability_of_a_certification_authority_pursuan/) · [law.co.il – Lessons from the Israeli E-Signature Law](https://www.law.co.il/en/articles/2011/09/29/Lessons-from-the-Israeli-Electronic-Signature-Law/) · [Adobe – E-signature legality, Israel](https://helpx.adobe.com/legal/esignatures/regulations/israel.html) · [RCIP – Electronic Signature in Israel](https://www.rcip.co.il/en/?p=4665)

---

## 3. Removing or altering copyright management information (CMI)

- **US:** DMCA, 17 U.S.C. **§1202**, prohibits knowingly removing or altering CMI, or distributing works whose CMI has been removed, in order to facilitate infringement. Statutory damages are $2,500–$25,000 per violation (§1203).
- **EU:** InfoSoc Directive 2001/29/EC **Art. 7** gives similar protection for rights-management information. Art. 6 covers technological protection measures (TPM).
- **Israel: there is no explicit provision.** The 2007 Act has **no** CMI-removal offence and **no** anti-circumvention (TPM/DRM) rules. A proposal to add them was dropped during the legislative process. Israel's answer to WIPO's questionnaire states that its statute does not protect rights management information. Israel has **not ratified** the WIPO Copyright Treaty (WCT), which is the treaty that requires these rules. We found no amendment through 2026 that changes this, but check the current text.
- **Indirect protection in Israel:**
  - Removing the author's name or credit can infringe the **attribution right**, s. 46(1). This does not apply to computer programs.
  - Removing a visible notice by editing an image can infringe the **integrity right**, s. 46(2), and the reproduction or adaptation right (s. 11, s. 16).
  - Removing the notice shows awareness of the copyright. That defeats s. 58 innocent infringement and weighs on s. 56 damages, since bad faith increases the award.
- **Abroad:** works distributed to the US or EU benefit from §1202 / Art. 7 there. This is a strong reason to embed **standard, machine-readable** CMI (XMP/IPTC).

Sources: [17 U.S.C. §1202 (Cornell LII)](https://www.law.cornell.edu/uscode/text/17/1202) · [Directive 2001/29/EC (EUR-Lex)](https://eur-lex.europa.eu/eli/dir/2001/29/oj) · [WIPO – Israel questionnaire response](https://www.wipo.org/export/sites/www/copyright/en/docs/limitations/il.pdf) · [infojustice – Limitations and exceptions in Israel](https://infojustice.org/?p=20276) · [IIPA Israel submission](https://iipa.org/files/uploads/2018/01/IIPAIsraelOCRsubmissionFINAL110909.pdf) · [law.co.il – 2022 Guide to Israeli Copyright Law](https://www.law.co.il/en/news/2022/03/13/2022-guide-israeli-copyright-law/)

---

## 4. Evidence in practice: proving authorship and date

**Admissibility.** Under the Evidence Ordinance (פקודת הראיות [נוסח חדש], התשל"א-1971), electronic records are generally admissible. The court assesses their weight.
- The "institutional record" (רשומה מוסדית) rules, ss. 35–36, which cover computer output (פלט), apply to records a business keeps in its ordinary course. An individual's own logs may not qualify.
- In practice, the owner, plus an expert where needed, will testify about how hashes, signatures and timestamps work. The tool should make that testimony easy by producing clear, reproducible verification output.
- An Electronic Signature Law s. 3 presumption, if obtained, adds weight.

**Useful evidence, from strongest to weakest:**
1. **Original source material:** RAW camera files with EXIF, layered or project files, drafts, and version-control history (git commits). This is the best evidence of authorship.
2. **Trusted timestamp, RFC 3161 TSA:** a third-party Time-Stamp Authority signs the file's hash and the time. This proves the file existed no later than time T.
   - Free option: FreeTSA.
   - Commercial options: DigiCert, Sectigo, GlobalSign.
   - The TSA token (`.tsr`) should be stored alongside the signature.
3. **OpenTimestamps (Bitcoin anchoring):** a free, decentralized alternative or complement to a TSA.
4. **SHA-256 hash plus Ed25519 signature:** proves integrity and that the holder of the key signed the file.
5. **Public key published early, in several independent places:** links the key to the person, as described in §2.2.
6. **A public signing log:** for example, a git repository of signature manifests pushed to GitHub. This gives a third-party record of dates.
7. Optionally, a notarized affidavit or deposit for high-value works (lawyer/notary, נוטריון).

---

## 5. Privacy: personal phone and email in distributed files

- **Privacy Protection Law 1981 (חוק הגנת הפרטיות, התשמ"א-1981), Amendment 13, in force 14 Aug 2025.** It defines personal data broadly: any data about an identified or identifiable person.
  - Yehuda's choice to disclose his **own** details is consent and is lawful.
  - The risk is **practical**. Once distributed, metadata cannot be recalled. Scrapers harvest it, which leads to spam, phishing, SIM-swap or social-engineering attacks, and harassment.
- **Third parties:** if the tool is later used by others, or embeds other people's data (for example, people in photos, or EXIF GPS data showing where they live), those users take on data-controller obligations.
- **EXIF and XMP can leak data without anyone noticing:**
  - GPS location
  - camera and lens serial numbers
  - device owner name
  - software paths
  - edit history

**Recommendation:**
- **Phone number: off by default.** Include it only with an explicit flag (`--include-phone`). Never put it in the visible watermark by default.
- **Email: optional.** Prefer a dedicated contact address or a **URL** (`xmpRights:WebStatement`, a "rights/contact" page) over a personal email. The page can be updated later. Embedded data cannot.
- **Strip GPS and device serials by default** when signing images (`--keep-exif` to opt out). Warn if GPS is present.
- Store personal details in a local config file such as `~/.config/sign-artifacts/identity.toml`, never in the repository.

Sources: [Pearl Cohen – Amendment 13](https://www.pearlcohen.com/major-amendment-to-israeli-privacy-law-set-to-take-effect/) · [Baker McKenzie – Israel key definitions](https://resourcehub.bakermckenzie.com/en/resources/global-data-and-cyber-handbook/emea/israel/topics/key-definitions) · [DLA Piper – Data protection in Israel](https://www.dlapiperdataprotection.com/?c=IL) · [Goldfarb – Amendment 13](https://www.goldfarb.com/amendment-13-to-the-israeli-privacy-protection-law/)

---

## 6. Recommended notice wording

**Year** = the year of first publication. For works revised over several years, use a range: `© 2024–2026`.

**English (default):**
> © 2026 Yehuda Korotkin. All rights reserved.

**Hebrew:**
> © 2026 יהודה קורוטקין. כל הזכויות שמורות.

**Extended statement for text and PDF footers, or an embedded rights statement:**
> © 2026 Yehuda Korotkin. All rights reserved. No part of this work may be reproduced, distributed, modified or used to create derivative works without prior written permission of the author. Authenticity can be verified with the author's public key: <URL>.
>
> © 2026 יהודה קורוטקין. כל הזכויות שמורות. אין להעתיק, להפיץ, לשנות או ליצור יצירות נגזרות מיצירה זו, כולה או חלקה, ללא אישור מראש ובכתב מהיוצר. ניתן לאמת את מקוריות הקובץ באמצעות המפתח הציבורי של היוצר: <URL>.

**License options.** Make the license a configurable field. The default is all rights reserved.
- `All rights reserved` is the default and most protective option.
- Creative Commons, for example `CC BY-NC-ND 4.0` or `CC BY 4.0`, with a link to `https://creativecommons.org/licenses/...`. Israeli courts have enforced CC licenses.
  - Use the **"BY"** (attribution) element if any CC license is chosen. It reinforces the s. 46 attribution right.
  - Note that a CC license is **irrevocable** for copies already distributed.
- An optional AI/TDM reservation: "Text and data mining / AI training not permitted." Embed it as IPTC `plus:DataMining = DMI-PROHIBITED`.
  - It is effective under EU DSM Art. 4(3).
  - Its effect in Israel is uncertain. The Ministry of Justice's 2022 opinion leaned toward treating ML training as fair use (שימוש הוגן).

**Fields to embed:**
| Concept | Image (XMP / IPTC / EXIF) | PDF | Text |
|---|---|---|---|
| Notice | `dc:rights`, IPTC `CopyrightNotice` (2:116), EXIF `Copyright` | XMP `dc:rights`, Info `/Copyright` (custom) | Header or footer line |
| Author | `dc:creator`, IPTC By-line (2:80), EXIF `Artist` | `/Author`, `dc:creator` | `Author:` line |
| Copyrighted flag | `xmpRights:Marked = True` | same (XMP) | — |
| License / usage terms | `xmpRights:UsageTerms`, `xmpRights:WebStatement` | same | `License:` line |
| Credit | `photoshop:Credit` / IPTC `Credit Line` | — | — |
| Contact (optional) | `Iptc4xmpCore:CreatorContactInfo` (email / URL; **no phone by default**) | XMP | optional |
| Date | `xmp:CreateDate`, `photoshop:DateCreated` | `/CreationDate` | `Date:` |
| Content hash, key ID, signature reference | custom XMP namespace (e.g., `sa:`), or sidecar | custom XMP, or embedded file / detached signature | detached `.sig` or signed trailer block |
| AI / TDM | `plus:DataMining` | XMP | statement line |

---

## 7. Requirements and recommendations for the software team

1. **Visible notice:**
   - On images, render `© {year} {name}` with configurable position, opacity and size. Optionally render it twice (corner plus a subtle tiled pattern), because a single corner mark is easy to crop.
   - On PDFs, add a page footer.
   - On text files, add a header or footer comment.
   - The name in the notice is what triggers the s. 64 presumption ("in the usual manner"), so it is the most important legal feature.
2. **Machine-readable CMI:** write standard XMP + IPTC + EXIF fields (§6 table) so the notice survives in DAMs and is recognized abroad (DMCA §1202 / EU Art. 7).
3. **Cryptographic signature:**
   - Sign the SHA-256 of the **final** file with Ed25519 (detached `.sig`, or a manifest embedded where the format allows).
   - Embed the key fingerprint.
   - Provide a `verify` command that prints the hash, key fingerprint, signer name, signing time and TSA time, with a clear PASS/FAIL.
4. **Trusted timestamp:** optional but recommended.
   - Request an RFC 3161 token (configurable TSA URL; FreeTSA as the default) and store it with the signature.
   - Optionally support OpenTimestamps.
5. **Key management:**
   - Generate the keypair locally.
   - Protect the private key with a passphrase or the OS keychain. Never commit it to the repository.
   - Export the public key with its fingerprint.
   - Document publishing the public key on a website and GitHub.
   - Support key rotation and revocation notices.
6. **Signing log:** keep an append-only local manifest (file name, hash, date, license, TSA token), and optionally push it to a public git repository. This serves as dated evidence.
7. **Privacy defaults:**
   - Phone **off** by default. Email optional. Prefer a URL.
   - Strip EXIF GPS and device serials by default.
   - Keep identity in a local config file, not in code.
8. **Configurable license** (All rights reserved by default, CC options available) and **language** (EN / HE / both). Hebrew rendering needs correct RTL/BiDi handling and a font with Hebrew glyphs.
9. **Do not over-claim** in the tool's output or docs:
   - The signature proves integrity and key possession, not authorship or creation date.
   - Copyright exists without the tool.
10. **No DRM.** Israeli law gives no special protection to TPMs, and DRM adds little. Focus on attribution, notice and evidence.
11. **Optional future feature:** PAdES/X.509 PDF signing, so users who hold a certified Israeli certificate (חתימה מאושרת) can use it. Not needed for copyright.
12. **Signing order:** sign last. Any change after signing, including metadata stripping by social networks, invalidates the signature. `verify` should explain this rather than just report "invalid."
