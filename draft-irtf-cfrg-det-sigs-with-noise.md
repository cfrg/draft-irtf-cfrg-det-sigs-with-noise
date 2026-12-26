---
title: "Hedged ECDSA and EdDSA Signatures"
category: info
updates: 6979, 8032

docname: draft-irtf-cfrg-det-sigs-with-noise-latest
submissiontype: IRTF
number:
date:
consensus: true
v: 3
area: "IRTF"
workgroup: "Crypto Forum"
keyword:
 - hedged signatures
 - deterministic signatures
 - ECDSA
 - EdDSA
 - side-channel attacks
 - fault injection attacks
venue:
  group: "Crypto Forum"
  type: "Research Group"
  mail: "cfrg@ietf.org"
  arch: "https://mailarchive.ietf.org/arch/search/?email_list=cfrg"
  github: "cfrg/draft-irtf-cfrg-det-sigs-with-noise"
  latest: "https://cfrg.github.io/draft-irtf-cfrg-det-sigs-with-noise/draft-irtf-cfrg-det-sigs-with-noise.html"

author:
      -
        name: John | Preuß Mattsson
        organization: Ericsson
        email: john.mattsson@ericsson.com
      -
        name: Erik Thormarker
        organization: Ericsson
        email: erik.thormarker@ericsson.com
      -
        name: Sini Ruohomaa
        organization: Ericsson
        email: sini.ruohomaa@ericsson.com
      -
        name: Danny Niu
        email: dannyniu@hotmail.com

normative:
  RFC2119:
  RFC6979:
  RFC8032:
  RFC8174:
  RFC8692:

  FIPS-186-5:
    target: https://doi.org/10.6028/NIST.FIPS.186-5
    title: Digital Signature Standard (DSS)
    seriesinfo: "NIST FIPS PUB 186-5"
    author:
      -
        ins: "National Institute of Standards and Technology (NIST)"
    date: February 2023

  SP800-90Ar1:
    target: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-90Ar1.pdf
    title: "Recommendation for Random Number Generation Using Deterministic Random Bit Generators"
    seriesinfo: "NIST SP 800-90A Revision 1"
    author:
      -
        ins: "National Institute of Standards and Technology (NIST)"
    date: June 2015

  SHA3:
    target: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf
    title: "SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions"
    seriesinfo: "NIST FIPS PUB 202"
    author:
      -
        ins: "National Institute of Standards and Technology (NIST)"
    date: August 2015

  KMAC:
    target: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-185.pdf
    title: "SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash and ParallelHash"
    seriesinfo: "NIST SP 800-185"
    author:
      -
        ins: "National Institute of Standards and Technology (NIST)"
    date: December 2016

informative:

  RFC9591:

  BSI:
    target: https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Zertifizierung/Interpretationen/AIS_46_ECCGuide_e_pdf.pdf?__blob=publicationFile
    title: "Minimum Requirements for Evaluating Side-Channel Attack Resistance of Elliptic Curve Implementations"
    author:
      -
        ins: "Bundesamt für Sicherheit in der Informationstechnik"
    date: November 2016

  Minerva19:
    target: https://minerva.crocs.fi.muni.cz/
    title: Minerva
    author:
      -
        ins: Centre for Research on Cryptography and Security (CRoCS)
    date: October 2019

  RowHammer14:
    target: https://users.ece.cmu.edu/~yoonguk/papers/kim-isca14.pdf
    title: "Flipping Bits in Memory Without Accessing Them: An Experimental Study of DRAM Disturbance Errors"
    author:
      -
        ins: Y. Kim
      -
        ins: R. Daly
      -
        ins: J. Kim
      -
        ins: C. Fallin
      -
        ins: J. Lee
      -
        ins: D. Lee
      -
        ins: C. Wilkerson
      -
        ins: K. Lai
      -
        ins: O. Mutlu
    date: June 2014

  Plundervolt19:
    target: https://plundervolt.com/
    title: "Plundervolt: Software-based Fault Injection Attacks against Intel SGX"
    seriesinfo: "IEEE Symposium on Security and Privacy 2020"
    author:
      -
        ins: K. Murdock
      -
        ins: D. Oswald
      -
        ins: F. Garcia
      -
        ins: J. Van Bulck
      -
        ins: D. Gruss
      -
        ins: F. Piessens
    date: May 2020

  TPM-Fail19:
    target: https://tpm.fail/
    title: "TPM-FAIL: TPM meets Timing and Lattice Attacks"
    author:
      -
        ins: D. Moghimi
      -
        ins: B. Sunar
      -
        ins: T. Eisenbarth
      -
        ins: N. Heninger
    date: November 2019

  XEdDSA:
    target: https://signal.org/docs/specifications/xeddsa/
    title: The XEdDSA and VXEdDSA Signature Schemes
    author:
      -
        ins: Signal
    date: October 2016

  libHydrogen:
    target: https://github.com/jedisct1/libhydrogen
    title: The Hydrogen library

  libSodium:
    target: https://github.com/jedisct1/libsodium
    title: The Sodium library

  Notice-186-5:
    target: https://www.federalregister.gov/documents/2019/10/31/2019-23742/request-for-comments-on-fips-186-5-and-sp-800-186
    title: Request for Comments on FIPS 186-5 and SP 800-186
    author:
      -
        ins: "National Institute of Standards and Technology (NIST)"
    date: October 2019

  FIPS-204:
    target: https://doi.org/10.6028/NIST.FIPS.204
    title: Module-Lattice-Based Digital Signature Standard
    seriesinfo: "NIST FIPS PUB 204"
    author:
      -
        ins: "National Institute of Standards and Technology (NIST)"
    date: August 2024

  SideChannel:
    target: https://arxiv.org/pdf/1611.03748.pdf
    title: "Systematic Classification of Side-Channel Attacks: A Case Study for Mobile Devices"
    author:
      -
        ins: R. Spreitzer
      -
        ins: V. Moonsamy
      -
        ins: T. Korak
      -
        ins: S. Mangard
    date: December 2017

  BCPST14:
    target: http://citeseerx.ist.psu.edu/viewdoc/download?doi=10.1.1.854.7836&rep=rep1&type=pdf
    title: "Online Template Attacks"
    author:
      -
        ins: L. Batina
      -
        ins: L. Chmielewski
      -
        ins: L. Papachristodoulou
      -
        ins: P. Schwabe
      -
        ins: M. Tunstall
    date: December 2014

  SH16:
    target: https://www.cs2.deib.polimi.it/slides_16/01_Seuschek_Deterministic_Signatures.pdf
    title: "A Cautionary Note: Side-Channel Leakage Implications of Deterministic Signature Schemes"
    author:
      -
        ins: H. Seuschek
      -
        ins: J. Heyszl
      -
        ins: F. De Santis
    date: January 2016

  BP16:
    target: https://link.springer.com/chapter/10.1007/978-3-319-44524-3_11
    title: A Note on Fault Attacks Against Deterministic Signature Schemes (Short Paper)
    author:
      -
        ins: A. Barenghi
      -
        ins: G. Pelosi
    date: September 2016

  RP17:
    target: https://romailler.ch/ddl/10.1109_FDTC.2017.12_eddsa.pdf
    title: Practical fault attack against the Ed25519 and EdDSA signature schemes
    author:
      -
        ins: Y. Romailler
      -
        ins: S. Pelissier
    date: September 2017

  ABFJLM17:
    target: https://eprint.iacr.org/2017/975
    title: Differential Attacks on Deterministic Signatures
    author:
      -
        ins: C. Ambrose
      -
        ins: J. Bos
      -
        ins: B. Fay
      -
        ins: M. Joye
      -
        ins: M. Lochter
      -
        ins: B. Murray
    date: October 2017

  SBBDS17:
    target: https://eprint.iacr.org/2017/985.pdf
    title: Breaking Ed25519 in WolfSSL
    author:
      -
        ins: N. Samwel
      -
        ins: L. Batina
      -
        ins: G. Bertoni
      -
        ins: J. Daemen
      -
        ins: R. Susella
    date: October 2017

  PSSLR17:
    target: https://eprint.iacr.org/2017/1014
    title: Attacking Deterministic Signature Schemes using Fault Attacks
    author:
      -
        ins: D. Poddebniak
      -
        ins: J. Somorovsky
      -
        ins: S. Schinzel
      -
        ins: M. Lochter
      -
        ins: P. Rösler
    date: October 2017

  SB18:
    target: https://nielssamwel.nl/papers/africacrypt2018_fault.pdf
    title: "Practical Fault Injection on Deterministic Signatures: The Case of EdDSA"
    author:
      -
        ins: N. Samwel
      -
        ins: L. Batina
    date: April 2018

  WPB19:
    target: https://eprint.iacr.org/2019/358.pdf
    title: "One trace is all it takes: Machine Learning-based
Side-channel Attack on EdDSA"
    author:
      -
        ins: L. Weissbart
      -
        ins: S. Picek
      -
        ins: L. Batina
    date: July 2019

  AOTZ19:
    target: https://eprint.iacr.org/2019/956
    title: Security of Hedged Fiat–Shamir Signatures under Fault Attacks
    author:
      -
        ins: D. Aranha
      -
        ins: C. Orlandi
      -
        ins: A. Takahashi
      -
        ins: G. Zaverucha
    date: September 2019

  BCJZ21:
    target: https://eprint.iacr.org/2020/823
    title: "The Provable Security of Ed25519: Theory and Practice"
    seriesinfo:
      "IEEE": "Symposium on Security and Privacy (S&P)"
    author:
      -
        ins: J. Brendel
      -
        ins: C. Cremers
      -
        ins: D. Jackson
      -
        ins: M. Zhao
    date: May 2021

  BIP146:
    target: https://github.com/bitcoin/bips/blob/master/bip-0146.mediawiki
    title: "Dealing with signature encoding malleability"
    seriesinfo:
      "Bitcoin Improvement Proposal": "146"
    author:
      -
        ins: J. Lau
      -
        ins: P. Wuille
    date: August 2016

  CGN20:
    target: https://eprint.iacr.org/2020/1244
    title: "Taming the many EdDSAs"
    seriesinfo:
      "Security Standardisation Research (SSR)": "2020"
    author:
      -
        ins: K. Chalkias
      -
        ins: F. Garillot
      -
        ins: V. Nikolaenko
    date: December 2020

  CDFFJ21:
    target: https://eprint.iacr.org/2020/1525
    title: "BUFFing signature schemes beyond unforgeability and the case of post-quantum signatures"
    seriesinfo:
      "IEEE": "Symposium on Security and Privacy (S&P)"
    author:
      -
        ins: C. Cremers
      -
        ins: S. Düzlü
      -
        ins: R. Fiedler
      -
        ins: M. Fischlin
      -
        ins: C. Janson
    date: May 2021

  FG19:
    target: https://eprint.iacr.org/2019/1053
    title: Modeling Memory Faults in Signature and Encryption Schemes
    author:
      -
        ins: M. Fischlin
      -
        ins: F. Günther
    date: September 2019

  Kampanakis16:
    target: https://blogs.cisco.com/security/fips-and-deterministic-ecdsa-achieving-robust-security-and-conformance
    title: "FIPS and Deterministic ECDSA: Achieving robust security and conformance"
    author:
      -
        ins: P. Kampanakis
    date: December 2016

  Langley13:
    target: https://www.imperialviolet.org/2013/06/15/suddendeathentropy.html
    title: "Sudden Death Entropy Failures"
    author:
      -
        ins: A. Langley
    date: June 2013

  OpenSSL13a:
    target: https://github.com/openssl/openssl/commit/8a99cb29d1f0013243a532bccc1dc70ed678eebe
    title: "Add secure DSA nonce flag"

  OpenSSL13b:
    target: https://github.com/openssl/openssl/commit/190c615d4398cc6c8b61eb7881d7409314529a75
    title: "Make `safe' (EC)DSA nonces the default"

  Comments-186-5:
    target: https://csrc.nist.gov/CSRC/media/Publications/fips/186/5/draft/documents/fips-186-5-draft-comments-received.pdf
    title: "Public Comments Received on Draft FIPS 186-5: Digital Signature Standards (DSS)"
    date: March 2021

  Bernstein19:
    target: https://blog.cr.yp.to/20191024-eddsa.html
    title: "Why EdDSA held up better than ECDSA against Minerva"
    author:
      -
        ins: D. Bernstein
    date: October 2019

  Bernstein14:
    target: https://blog.cr.yp.to/20140323-ecdsa.html
    title: "How to design an elliptic-curve signature system"
    author:
      -
        ins: D. Bernstein
    date: March 2014

  Cao20:
    target: https://eprint.iacr.org/2020/803
    title: "Lattice-based Fault Attacks on Deterministic Signature Schemes of ECDSA and EdDSA"
    author:
      -
        ins: Weiqiong Cao
      -
        ins: Hongsong Shi
      -
        ins: Hua Chen
      -
        ins: Jiazhe Chen
      -
        ins: Limin Fan
      -
        ins: Wenling Wu
    date: June 2020

  RFC8410:
  RFC9846:
  RFC7942:
  RFC9053:
  RFC9162:
  RFC9381:

  Go-ECDSA:
    target: https://github.com/golang/go/tree/master/src/crypto/internal/fips140/ecdsa
    title: "The Go Programming Language, package crypto/internal/fips140/ecdsa"
    author:
      -
        org: The Go Authors

  corecrypto:
    target: https://github.com/apple/corecrypto
    title: "corecrypto"
    author:
      -
        org: Apple Inc.

  MySuiteA:
    target: https://github.com/dannyniu/MySuiteA/tree/2023-hedged-dss
    title: "MySuiteA, branch 2023-hedged-dss"
    author:
      -
        ins: D. Niu

  rusty_mill:
    target: https://github.com/Rusty-Mill/rusty_mill
    title: "rusty_mill, crate rusty_pk"
    author:
      -
        org: Rusty-Mill

  scytale:
    target: https://github.com/user-serviceable-parts/scytale
    title: "scytale"
    author:
      -
        org: user-serviceable-parts

  noble-curves:
    target: https://github.com/paulmillr/noble-curves
    title: "noble-curves"
    author:
      -
        ins: P. Miller

  Mattsson-04:
    target: https://datatracker.ietf.org/doc/html/draft-mattsson-cfrg-det-sigs-with-noise-04
    title: "Deterministic ECDSA and EdDSA Signatures with Additional Randomness"
    seriesinfo: "Internet-Draft, draft-mattsson-cfrg-det-sigs-with-noise-04"
    date: February 2022
    author:
      -
        ins: J. Preuß Mattsson
      -
        ins: E. Thormarker
      -
        ins: S. Ruohomaa

--- abstract

Deterministic elliptic-curve signatures such as deterministic ECDSA and EdDSA have gained popularity over randomized ECDSA as their security does not depend on a source of high-quality randomness. Recent research, however, has found that implementations of these signature algorithms may be vulnerable to certain side-channel and fault injection attacks due to their deterministic nature. One countermeasure to such attacks is hedged signatures where the calculation of the per-message secret number includes both fresh randomness and the message. This document updates RFC 6979 and RFC 8032 to recommend hedged constructions in deployments where side-channel attacks and fault injection attacks are a concern. Signature verification is unchanged.

--- middle

# Introduction

This document updates {{RFC6979}} and {{RFC8032}} to recommend hedged constructions in deployments where side-channel and fault injection attacks are a concern. Produced signatures remain fully compatible with unmodified ECDSA and EdDSA verifiers and existing key pairs can continue to be used. For new deployments with these concerns, it is RECOMMENDED to use Hedged EdDSA as specified in {{HedgedEdDSA}} rather than ECDSA. As the precise use of random bytes is specified, implementations can be tested against the test vectors in {{test}} using the derandomized interface in {{interface}}.

## Randomized and Deterministic Signatures

In Elliptic-Curve Cryptography (ECC) signature algorithms, the per-message secret number has traditionally been generated from a random number generator (RNG). The security of such algorithms depends on the cryptographic quality of the random number generation and biases in the randomness may have catastrophic effects such as compromising private keys (see e.g., {{Bernstein19}}). Repeated per-message secret numbers have caused several severe security accidents in practice. As stated in {{RFC6979}}, the need for a cryptographically secure source of randomness is also a hindrance to deployment of randomized ECDSA {{FIPS-186-5}} in architectures where secure random number generation is challenging, in particular, embedded IoT systems and smartcards. {{ABFJLM17}} does however state that smartcards typically have a high-quality RNG on board, which makes it significantly easier and faster to use the RNG instead of doing a hash computation.

In deterministic ECC signature schemes such as Deterministic Elliptic Curve Digital Signature Algorithm (ECDSA) {{RFC6979}} {{FIPS-186-5}} and Edwards-curve Digital Signature Algorithm (EdDSA) {{RFC8032}} {{FIPS-186-5}}, the per-message secret number is instead generated in a fully deterministic way as a function of the message and the private key. Except for key generation, the security of such deterministic signatures does not rely on a source of high-quality randomness. This makes verification of implementations easier. As they are presumed to be safer, deterministic signatures have gained popularity and are referenced and recommended by a large number of RFCs, for example {{RFC8410}}, {{RFC9053}}, and {{RFC9846}}.

## Attacks on Deterministic Signatures

Side-channel attacks are potential attack vectors for implementations of cryptographic algorithms. Side-channel attacks can in general be classified along three orthogonal axes: passive vs. active, physical vs. logical, and local vs. remote {{SideChannel}}. Power analysis has been shown to recover the scalar used in an elliptic curve scalar multiplication {{BCPST14}}, and timing attacks {{Minerva19}} {{TPM-Fail19}} have allowed practical recovery of the private key in some existing implementations of randomized ECDSA. {{BSI}} summarizes minimum requirements for evaluating side-channel attacks of elliptic curve implementations and writes that deterministic ECDSA and EdDSA require extra care. The deterministic ECDSA specification {{RFC6979}} notes that the deterministic generation of per-message secret numbers may be useful to an attacker in some forms of side-channel attacks and as stated in {{Minerva19}}, deterministic signatures like {{RFC6979}} and {{RFC8032}} might help an attacker to reduce the noise in the side-channel when the same message is signed multiple times. Research {{SH16}} {{BP16}} {{RP17}} {{ABFJLM17}} {{SBBDS17}} {{PSSLR17}} {{SB18}} {{WPB19}} {{AOTZ19}} {{FG19}} has theoretically and experimentally analyzed the resistance of deterministic ECC signature algorithms against side-channel and fault injection attacks. The conclusions are that deterministic signature algorithms have theoretical weaknesses against certain instances of these types of attacks and that the attacks are practically feasible in some environments. These types of attacks may be of particular concern for hardware implementations such as embedded IoT devices and smartcards where the adversary can be assumed to have access to the device to induce faults and measure its side-channels such as timing information, power consumption, electromagnetic leaks, or sound with low signal-to-noise ratio. A good summary of fault attacks is given by {{Cao20}}. See also the discussions and references in {{Comments-186-5}}.

Fault attacks may also be possible without physical access to the device. RowHammer {{RowHammer14}} showed how an attacker can induce DRAM bit-flips in memory areas the attacker should not have access to. Plundervolt {{Plundervolt19}} showed how an attacker with root access can use frequency and voltage scaling interfaces to induce faults that bypass even secure execution technologies. RowHammer can e.g., be used in operating systems with several processes or cloud scenarios with virtualized servers. Protocols like TLS, SSH, and IKEv2 that add a random number to the message to be signed mitigate some types of attacks {{PSSLR17}}.

Government agencies have published warnings about these attacks. In {{Notice-186-5}} and {{FIPS-186-5}}, NIST warns about side-channel and fault injection attacks, but states that deterministic ECDSA may be desirable for devices that lack good randomness. The quantum-resistant ML-DSA {{FIPS-204}} standardized by NIST uses hedged signing by default. BSI has published {{BSI}} and researchers from BSI have co-authored two research papers {{ABFJLM17}} {{PSSLR17}} on attacks on deterministic signatures. For many industries it is important to be compliant with both RFCs and government publications.

Note that the deterministic derivation of the per-message secret number is not secure in multi-party signature protocols such as FROST {{RFC9591}}.

## Hedged Signatures

One countermeasure to entropy failures, side-channel attacks, and fault injection attacks recommended by {{Langley13}} {{RP17}} {{ABFJLM17}} {{SBBDS17}} {{PSSLR17}} {{SB18}} {{AOTZ19}} {{FG19}} and implemented in {{OpenSSL13a}} {{OpenSSL13b}} {{XEdDSA}} {{libSodium}} {{libHydrogen}} is to generate the per-message secret number from a random string, a secret key, and the message. This combines the security benefits of fully randomized per-message secret numbers with the security benefits of fully deterministic secret numbers. Such a hedged construction protects against key compromise due to weak random number generation, but still effectively prevents many side-channel and fault injection attacks that exploit determinism. Hedged constructions require minor changes to the implementation, do not increase the number of elliptic curve point multiplications, and are therefore suitable for constrained IoT.

For ECDSA, Section 3.6 of {{RFC6979}} describes a variant of deterministic ECDSA that adds non-repeating additional data k' to the per-message secret number generation. {{Kampanakis16}} describes an alternative approach for ECDSA, compliant with FIPS 186, where message specific pseudo-random information is used as an additional input to the random number generation to create the per-message secret number. {{Bernstein14}} states that generation of the per-message secret number from a subset of a random string, a secret key, the message, and a message counter is common in DSA/ECDSA implementations. For EdDSA, adding randomness to the per-message secret number is not compliant with {{RFC8032}}.

# Conventions Used in This Document

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 {{RFC2119}} {{RFC8174}} when, and only when, they appear in all capitals, as shown here.

# Hedged EdDSA {#HedgedEdDSA}

This document updates RFC 8032 (EdDSA) with hedged variants of EdDSA. These variants are called Hedged EdDSA. The signatures are compatible with existing EdDSA verifiers.

Update to RFC 8032: In deployments where side-channel and fault injection attacks are a concern, the following steps are RECOMMENDED.

For Ed25519ph, Ed25519ctx, and Ed25519, the following step replaces step (2) in Section 5.1.6 of {{RFC8032}}:

~~~~~~~~~~~~~~~~~~~~~~~
2.  Compute the digest SHA-512(prefix || Z), where Z is 32 octets of
    random data. Let prefix’ denote the leftmost half of the digest.
    Compute SHA-512(dom2(F, C) || prefix’ || PH(M)), where M is the
    message to be signed.  Interpret the 64-octet digest as a
    little-endian integer r.
~~~~~~~~~~~~~~~~~~~~~~~

For Ed448ph and Ed448, the following step replaces step (2) in Section 5.2.6 of {{RFC8032}}:

~~~~~~~~~~~~~~~~~~~~~~~
2.  Compute the digest SHAKE256(prefix || Z, 114), where Z is 57
    octets of random data. Let prefix’ denote the leftmost half of
    the digest. Compute SHAKE256(dom4(F, C) || prefix’ || PH(M),
    114), where M is the message to be signed, F is 1 for Ed448ph, 0
    for Ed448, and C is the context to use. Interpret the 114-octet
    digest as a little-endian integer r.
~~~~~~~~~~~~~~~~~~~~~~~

# Hedged ECDSA {#HedgedECDSA}

This document updates RFC 6979 (deterministic ECDSA) with a hedged variant of ECDSA. This variant is called Hedged ECDSA. The signatures are compatible with existing ECDSA verifiers.

Update to RFC 6979: In ECDSA deployments where side-channel and fault injection attacks are a concern, the following steps are RECOMMENDED instead of steps (d) and (f) in Section 3.2 of {{RFC6979}}:

~~~~~~~~~~~~~~~~~~~~~~~
d.  Set:

       K = HMAC_K(V || 0x00 || Z || 000... || int2octets(x) || 000...
       || bits2octets(h1))

    where '||' denotes concatenation.  In other words, we compute
    HMAC with key K, over the concatenation of the following, in
    order: the current value of V, a sequence of eight bits of value
    0, random data Z (of the same length as int2octets(x)), a
    sequence of zero bits 000..., the encoding of the (EC)DSA private
    key x, a sequence of zero bits 000..., and the hashed message
    (possibly truncated and extended as specified by the bits2octets
    transform).  The non-negative number of zeroes 000... is chosen
    so that the length of (V || 0x00 || Z || 000...) and
    (int2octets(x) || 000...) are the smallest possible multiples
    of the block size of the hash function. The HMAC result is the
    new value of K.  Note that the private key x is in the [1, q-1]
    range, hence a proper input for int2octets, yielding rlen bits
    of output, i.e., an integral number of octets (rlen is a
    multiple of 8).
~~~~~~~~~~~~~~~~~~~~~~~
~~~~~~~~~~~~~~~~~~~~~~~
f.  Set:

       K = HMAC_K(V || 0x01 || Z || 000... || int2octets(x) || 000...
       || bits2octets(h1))

    Note that the "internal octet" is 0x01 this time. The string
    (Z || 000... || int2octets(x) || 000... || bits2octets(h1)),
    called provided_data in HMAC_DRBG, is the same as in step (d).
~~~~~~~~~~~~~~~~~~~~~~~

The construction in {{RFC6979}} can be seen as using HMAC_DRBG {{SP800-90Ar1}} with rejection sampling to generate the ECDSA per-message secret number (see Section 3.3 of {{RFC6979}}). With the updates in this document, Z can be seen as the combination of entropy_input and nonce (see the text on "extra strong" entropy input in Section 8.6.7 of {{SP800-90Ar1}}). The concatenation 000... \|\| int2octets(x) \|\| 000... \|\| bits2octets(h1) can be seen as the personalization_string. See Section 3.3 of {{RFC6979}} for the other parameters. This describes how the inputs correspond to those of HMAC_DRBG and does not imply that Z meets the entropy requirements in {{SP800-90Ar1}}.

## ECDSA with SHAKE and KMAC {#kmac}

When ECDSA is used with SHAKE {{SHA3}}, it is RECOMMENDED to use the KMAC construction {{KMAC}} with output length maclen = 8 · ⌈qlen / 8⌉, in bits, where qlen is the length in bits of the order of the base point of the elliptic curve {{RFC6979}} and ⌈x⌉ is the smallest integer greater than or equal to x.

When ECDSA is used with SHAKE128, it is RECOMMENDED to replace HMAC(K, M) in Section 3.2 of {{RFC6979}} with KMAC128(K, M, maclen, ""). When ECDSA is used with SHAKE256, it is RECOMMENDED to replace HMAC(K, M) in Section 3.2 of {{RFC6979}} with KMAC256(K, M, maclen, ""). K and V are then maclen / 8 octets long, and the block size used for the zero padding in steps (d) and (f) is the rate of KMAC, i.e., 168 octets for KMAC128 and 136 octets for KMAC256.

{{RFC8692}} and {{FIPS-186-5}} define the use of SHAKE128 with an output length of 256 bits and SHAKE256 with an output length of 512 bits.

## HMAC with Another Hash Function {#otherhash}

Some signing interfaces take the hash value h1 as input and do not know which hash function was used to compute it. As described in Section 3.6 of {{RFC6979}}, HMAC MAY then be used with another hash function than the one used to process the message. This also applies when the message is processed with SHAKE and KMAC is not used, in which case HMAC is used with a hash function such as SHA-512. The hash function used in HMAC determines the lengths of K and V and the block size used for the zero padding. The security is limited by the weaker of the two hash functions.

# Derandomized Signing Interface {#interface}

Known-answer testing requires deterministic functions. As in ML-DSA {{FIPS-204}}, the specification is therefore divided into two functions: Sign, which is used by applications and generates Z, and the derandomized function Sign_internal, which takes Z as an explicit input:

~~~~~~~~~~~~~~~~~~~~~~~
Sign(sk, M):
1.  Generate Z as zlen octets of random data. Return an error if the
    random number generation fails.
2.  Return Sign_internal(sk, M, Z).
~~~~~~~~~~~~~~~~~~~~~~~

~~~~~~~~~~~~~~~~~~~~~~~
Sign_internal(sk, M, Z):
1.  Return the signature of M under the private key sk, calculated
    as specified for Hedged EdDSA or Hedged ECDSA with the given
    value of Z.
~~~~~~~~~~~~~~~~~~~~~~~

Hedged EdDSA is specified in {{HedgedEdDSA}} and Hedged ECDSA in {{HedgedECDSA}}.

Any other inputs, such as the context C, are inputs to both functions. The length of Z is:

| Algorithm | zlen (octets) |
|---|---|
| Ed25519, Ed25519ctx, Ed25519ph | 32 |
| Ed448, Ed448ph | 57 |
| ECDSA | ⌈qlen / 8⌉ |
{: #zlen title="Length of Z"}

For EdDSA, Z has the same length as prefix, and for ECDSA, Z has the same length as int2octets(x). Z MUST be generated by a cryptographically secure method and MUST be kept secret.

Sign_internal can be tested with the test vectors in {{test}}. Other than for testing, Sign_internal SHOULD NOT be exposed to applications.

# Algorithm Names and Identifiers

The hedged variants only change how the signer generates the per-message secret number. Key pairs, signature formats, and verification are unchanged. Hedged ECDSA and Hedged EdDSA therefore use the same algorithm identifiers as ECDSA and EdDSA, no new identifiers are defined, and protocols that refer to {{RFC6979}} or {{RFC8032}} do not need to be changed. When there is a need to describe the behavior of a signer, terms such as "Hedged ECDSA", "Hedged EdDSA", and "Hedged Ed448" can be used.

Some protocols rely on the signer always producing the same signature for the same message, for example to prevent tracking in Certificate Transparency {{RFC9162}} or to derive keys from signatures. Hedged signing cannot be used in this way, and this document does not change the requirements of those protocols. Note that a verifier cannot enforce this property for deterministic ECDSA or EdDSA either, as anyone in possession of the private key can create many valid signatures of the same message. Protocols that need a unique and verifiable output can use a verifiable random function {{RFC9381}}.

# Security Considerations

## Randomness and Reuse of Z

The constructions in this document follow the high-level approach in {{XEdDSA}} of calculating the per-message secret number from secret key material, the message, and fresh randomness, but derive it in a different way. This does not re-introduce the strong security requirement of randomness needed by randomized ECDSA {{FIPS-186-5}}. The randomness of Z need not be perfect, but Z is required to be generated by a cryptographically secure method and to be kept secret, see {{interface}}. Even if the same random number Z is used to sign two different messages, the per-message secret numbers still depend on the private key and the message, as in deterministic ECDSA and EdDSA. Reusing Z therefore does not allow an attacker to compromise the private key with algebraic means as in fully randomized ECDSA {{FIPS-186-5}}. If Z is constant, signing is deterministic again and the protection against attacks that exploit determinism is lost.

## Security Properties

EdDSA as specified in {{RFC8032}} provides strong unforgeability under chosen message attacks (SUF-CMA) {{BCJZ21}}. This depends on the verification checks in {{RFC8032}}, which are not changed by this document. Note that many implementations of Ed25519 are not compliant with {{RFC8032}} and do not provide SUF-CMA {{CGN20}}.

ECDSA is intended to provide existential unforgeability under chosen message attacks (EUF-CMA) but not SUF-CMA, as (r, -s mod q) is also a valid signature when (r, s) is. Countermeasures against this malleability, such as only accepting signatures where s is at most q/2 {{BIP146}}, can continue to be used, but are not compliant with {{FIPS-186-5}}.

Some beyond unforgeability features (BUFF) {{CDFFJ21}}, such as message-bound signatures (MBS) and malicious-strong universal exclusive ownership (M-S-UEO), only depend on verification, which is not changed by this document. EdDSA provides MBS and M-S-UEO when small order elements are rejected {{BCJZ21}}. This is not required by {{RFC8032}} and is only done by some libraries {{CGN20}}. ECDSA provides neither MBS nor M-S-UEO.

## Side-Channel and Fault Injection Attacks

The constructions in this document aim to mitigate fault injection attacks that leverage determinism in deterministic ECDSA and EdDSA signatures (see e.g., {{ABFJLM17}}), by randomizing nonce generation. Fault injection attacks that achieve instruction skipping as in e.g., Section 3.4 of {{ABFJLM17}} are not necessarily stopped. The constructions also aim to mitigate attacks that use first order differential power analysis (DPA) against the hash computation of deterministic nonces in EdDSA and ECDSA (see e.g., {{ABFJLM17}} {{SBBDS17}}). The Hedged EdDSA construction mitigates the referenced first order DPA attacks by mixing prefix with Z before mixing it with any public variable data (message or context). Similarly, the Hedged ECDSA construction mixes x with a state randomized by Z before mixing it with public variable data (h1). This protection relies on Z being unknown to the attacker. The random bytes Z are re-used in steps (d) and (f) of Hedged ECDSA to align with HMAC_DRBG. This may make certain DPA attacks easier than if randomness had been sampled fresh for each respective step. Note however that V is updated between the steps and that the secret key x is processed in a new input block of the hash function after processing V and Z in each respective step.

Implementations need to follow best practices on how to protect against all side-channel attacks, not just attacks that exploit determinism, see for example {{BSI}}.

## Key Reuse

A key pair MAY be reused between implementations of the hedged constructions in this document and the non-hedged original constructions in {{RFC8032}} and Section 3.2 of {{RFC6979}}. The Hedged EdDSA construction in this document randomizes prefix in an intermediate step and preserves the domain separation between the different variants of EdDSA (see Section 8.6 of {{RFC8032}}). The Hedged ECDSA construction has a different HMAC input length in steps (d) and (f) of {{HedgedECDSA}} than the original construction in Section 3.2 of {{RFC6979}}. It is therefore impossible for an attacker to manipulate the parameters to the nonce generation process (between the different constructions) such that the HMAC input in steps (d) and (f) becomes identical for two distinct messages.

# IANA Considerations

This document has no IANA actions.

--- back

# Test Vectors {#test}

Each test vector gives the output of Sign_internal ({{interface}}) for the given Z. The private keys are from {{RFC8032}} and Appendix A.2 of {{RFC6979}}, and the message is the ASCII string "sample". All values are in hexadecimal.

## Hedged EdDSA

PREFIX’ is prefix’ in {{HedgedEdDSA}}. NONCE is r from step (2), reduced modulo the group order L and encoded in little-endian order.

### Hedged Ed25519

~~~~~~~~~~~~~~~~~~~~~~~
 SECRET KEY = 9d61b19deffd5a60ba844af492ec2cc44449c5697b326919
              703bac031cae7f60
 PUBLIC KEY = d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325
              af021a68f707511a
    MESSAGE = 73616d706c65
          Z = 000102030405060708090a0b0c0d0e0f1011121314151617
              18191a1b1c1d1e1f
    PREFIX’ = 6b051dd0c5b13a37382aafc5ffd7ab7697e92e8455966b6f
              a82b290cd3215353
      NONCE = f561eed442a316b535b41bd460d4bbd1dda74119dff86e45
              4c2a1a304b9c330b
  SIGNATURE = 71805036dbf7e6398424bad0c114923bea0ae7d9e312857a
              fcbd8f040f2517895e8d8f46b8e36f2414ca7b6694a9915f
              87f3d1a65fc37dd9f25a67d29439f90f
~~~~~~~~~~~~~~~~~~~~~~~

### Hedged Ed25519ctx

~~~~~~~~~~~~~~~~~~~~~~~
 SECRET KEY = 0305334e381af78f141cb666f6199f57bc3495335a256a95
              bd2a55bf546663f6
 PUBLIC KEY = dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb
              860cfee0ab248292
    MESSAGE = 73616d706c65
    CONTEXT = 666f6f
          Z = 000102030405060708090a0b0c0d0e0f1011121314151617
              18191a1b1c1d1e1f
    PREFIX’ = 00cfc914b70c3af4ed72ff6a93fff6777c556548f2bfe80b
              5301cdf90c5fe560
      NONCE = 8e0ce804d947605dd197a426492838209567a76a703a5001
              a8eac4150a01e805
  SIGNATURE = a2794b8b03f091d00e32706abe2c62c0f1a50f118b4fc299
              47a4c568fad827d5879132f3efa9870b4cc40030315a1bb3
              b3c2a1d60c1ad6e5094cc452b540060c
~~~~~~~~~~~~~~~~~~~~~~~

### Hedged Ed25519ph

~~~~~~~~~~~~~~~~~~~~~~~
 SECRET KEY = 9d61b19deffd5a60ba844af492ec2cc44449c5697b326919
              703bac031cae7f60
 PUBLIC KEY = d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325
              af021a68f707511a
    MESSAGE = 73616d706c65
    CONTEXT = (empty)
          Z = 000102030405060708090a0b0c0d0e0f1011121314151617
              18191a1b1c1d1e1f
    PREFIX’ = 6b051dd0c5b13a37382aafc5ffd7ab7697e92e8455966b6f
              a82b290cd3215353
      NONCE = 17c1693915fc5fb087d7ba474b14447d95d799768788d218
              1407fa87a938380e
  SIGNATURE = 4eb6a5b4b219e9f3fc9af1502a4cc7c6452818298bc624c9
              2e27851dae275a280bb53c431bdab82c290bf97ae5fda6f0
              4c7efc73fdd35dd9268656f6908c8605
~~~~~~~~~~~~~~~~~~~~~~~

### Hedged Ed448

~~~~~~~~~~~~~~~~~~~~~~~
 SECRET KEY = 6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f
              63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f
              032e7549a20098f95b
 PUBLIC KEY = 5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f
              8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6c
              d1fa1abeafe8256180
    MESSAGE = 73616d706c65
    CONTEXT = (empty)
          Z = 000102030405060708090a0b0c0d0e0f1011121314151617
              18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f
              303132333435363738
    PREFIX’ = ecce1213c8dc5cd9ab5ceb10d7e3daf96a9a68913f5350b8
              4043ca02ad5cd1fed4d2aad8285a0d1046feb864c3182c8a
              00b4146f4a138fd2f7
      NONCE = 7aca8ff1fef09b16068c39ab7df7a824b6815f238da7b6ab
              8c2d6ac02847b1d47157de36362ecfb05ba166c470a2c31c
              2c4ddeaed479f70400
  SIGNATURE = 00cc89cc3f469287d90241541cf9aabe55b36d04a4270916
              5561eda6c63e302bc26ca21e9c6e85aba12511ea2f01de2b
              5e2ba5c28be96b8900ff6b682406ee40bf833b0afc860664
              967cc1f1316e793a211bf427d1eb4722d5a7cf136d693848
              ae72a7259860714415abe9d0a2db35e11d00
~~~~~~~~~~~~~~~~~~~~~~~

### Hedged Ed448ph

~~~~~~~~~~~~~~~~~~~~~~~
 SECRET KEY = 6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f
              63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f
              032e7549a20098f95b
 PUBLIC KEY = 5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f
              8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6c
              d1fa1abeafe8256180
    MESSAGE = 73616d706c65
    CONTEXT = (empty)
          Z = 000102030405060708090a0b0c0d0e0f1011121314151617
              18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f
              303132333435363738
    PREFIX’ = ecce1213c8dc5cd9ab5ceb10d7e3daf96a9a68913f5350b8
              4043ca02ad5cd1fed4d2aad8285a0d1046feb864c3182c8a
              00b4146f4a138fd2f7
      NONCE = d2a508f9986d404819826fc0dbf61a61ed8a0894ba19665f
              6eb9018a759cdaa6661c1cb00534d78cd5957bdaa61d4ddf
              cac8c46fa3b87f1100
  SIGNATURE = b9f8e0bdf72bf620da8b63139d5c256af5d918cf75723d8a
              a59f6ea00831f1e261716e734f33553c1de1cbc8b1a2530b
              18c3389f6a432563800768e271a493a6d1a74af01417c886
              ca38de16a858f843df77d04afb474444c4ebd1ac104bffbd
              599561453bd67b5843698ee0ef5ffbba0800
~~~~~~~~~~~~~~~~~~~~~~~

## Hedged ECDSA

The names x, Ux, Uy, k, r, and s are as in Appendix A.2 of {{RFC6979}}.

### P-256 with SHA-256

~~~~~~~~~~~~~~~~~~~~~~~
          x = c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b12
              7b8a622b120f6721
         Ux = 60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6c
              e669622e60f29fb6
         Uy = 7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f51
              77a3c294d4462299
    message = 73616d706c65
          Z = 000102030405060708090a0b0c0d0e0f1011121314151617
              18191a1b1c1d1e1f
          k = c3e57ca528ad55c535bae4c494eba1518bb72ca23222376e
              7688db4c1cc15bbc
          r = 5d5e7971bde52833bd5397914c616e64175e47c0d8329925
              d16a3dc72bf7c20f
          s = 7aec33601649f5a95a193a0f9deb88f65a182a40075bbd1e
              9b451b0ee196d97e
~~~~~~~~~~~~~~~~~~~~~~~

### P-384 with SHA-384

~~~~~~~~~~~~~~~~~~~~~~~
          x = 6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba
              9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5
         Ux = ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e
              06aae5286b300c64def8f0ea9055866064a254515480bc13
         Uy = 8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9
              f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720
    message = 73616d706c65
          Z = 000102030405060708090a0b0c0d0e0f1011121314151617
              18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f
          k = cc3eece8043fd6af478e3885dd6cbf3b21056b3c6ae34fb8
              b9cffe8c04421c69164309513f7e6364c4bbe8ad1fc4ffeb
          r = 78c0bf158a99880ef9d199ee2196158162b1ddd04bfd962c
              6dc4315d69daf6f48cb5b7c06eae886bc91cf7d3b6ce8663
          s = 63d19a3012b9d1fa0abeaed70ca75ba1e7c08e46fd8fd052
              8b7e8a1f785b957ae1c8d7b429bd6b4691f9da720dea19f8
~~~~~~~~~~~~~~~~~~~~~~~

### P-521 with SHA-512

~~~~~~~~~~~~~~~~~~~~~~~
          x = 00fad06daa62ba3b25d2fb40133da757205de67f5bb0018f
              ee8c86e1b68c7e75caa896eb32f1f47c70855836a6d16fcc
              1466f6d8fbec67db89ec0c08b0e996b83538
         Ux = 01894550d0785932e00eaa23b694f213f8c3121f86dc97a0
              4e5a7167db4e5bcd371123d46e45db6b5d5370a7f20fb633
              155d38ffa16d2bd761dcac474b9a2f5023a4
         Uy = 00493101c962cd4d2fddf782285e64584139c2f91b47f87f
              f82354d6630f746a28a0db25741b5b34a828008b22acc23f
              924faafbd4d33f81ea66956dfeaa2bfdfcf5
    message = 73616d706c65
          Z = 000102030405060708090a0b0c0d0e0f1011121314151617
              18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f
              303132333435363738393a3b3c3d3e3f4041
          k = 0139aa1526f141c04e8d62f86788c8d57373e08d3898f2b7
              895bf8696c8c16a0b795b40287544637b74180a930e35107
              620ac4ed5dccc45f94ebec177e584cacfb10
          r = 019b08516a2cb39286291c3385f1bbb03d86138f35f59fc7
              05a2f3a2a58bf47ddad9c426768a9f3e40563bf05906d1a4
              091dfc1a85abc172bb2d64cf1198bfff91c4
          s = 01ceca66bcb5a85f8e10cbd8200e51e2656388fab78075e5
              1a3fffbfa02e4bff7c6c89a9e6b4753f13ce1f46a042bedb
              8004c11e9b353a46987929d50a0124494bc4
~~~~~~~~~~~~~~~~~~~~~~~

### P-256 with SHAKE128 and KMAC128

~~~~~~~~~~~~~~~~~~~~~~~
          x = c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b12
              7b8a622b120f6721
         Ux = 60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6c
              e669622e60f29fb6
         Uy = 7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f51
              77a3c294d4462299
    message = 73616d706c65
          Z = 000102030405060708090a0b0c0d0e0f1011121314151617
              18191a1b1c1d1e1f
          k = d1f9f9e3535fd7a8255ec52568c0e585c5ecb78d31d8f03f
              f55a9cd6f6290869
          r = 9ffc0783d6c45ce58716ef3417dd6978f7b88d5d2f92df1e
              1721f0cb4d26fe2b
          s = ce0df9d03e9fdf9caed9fdefc13c1dfdcc23001c7204d001
              beaeb77ca8cf93d1
~~~~~~~~~~~~~~~~~~~~~~~

### P-384 with SHAKE256 and KMAC256

~~~~~~~~~~~~~~~~~~~~~~~
          x = 6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba
              9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5
         Ux = ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e
              06aae5286b300c64def8f0ea9055866064a254515480bc13
         Uy = 8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9
              f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720
    message = 73616d706c65
          Z = 000102030405060708090a0b0c0d0e0f1011121314151617
              18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f
          k = 2d0d3bf5fd52699ff8a3a5ac91aff3a5cbff48e3e59aea41
              d70484d4056db0da3e49de2e1397414c1297f7454360d759
          r = 79d5312e2dc03a275ed4d03098558ca02828a90f2dacc49e
              19cc3db1789710cbf485ac008d40112947ed326fa876bcd6
          s = 567fdabbaceed3472a80a01881ac34a07bbadea663205b4b
              6e39dde1d0db28d041a9bf1859691a0341edaf6a36ca2de5
~~~~~~~~~~~~~~~~~~~~~~~

### P-521 with SHAKE256 and KMAC256

~~~~~~~~~~~~~~~~~~~~~~~
          x = 00fad06daa62ba3b25d2fb40133da757205de67f5bb0018f
              ee8c86e1b68c7e75caa896eb32f1f47c70855836a6d16fcc
              1466f6d8fbec67db89ec0c08b0e996b83538
         Ux = 01894550d0785932e00eaa23b694f213f8c3121f86dc97a0
              4e5a7167db4e5bcd371123d46e45db6b5d5370a7f20fb633
              155d38ffa16d2bd761dcac474b9a2f5023a4
         Uy = 00493101c962cd4d2fddf782285e64584139c2f91b47f87f
              f82354d6630f746a28a0db25741b5b34a828008b22acc23f
              924faafbd4d33f81ea66956dfeaa2bfdfcf5
    message = 73616d706c65
          Z = 000102030405060708090a0b0c0d0e0f1011121314151617
              18191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f
              303132333435363738393a3b3c3d3e3f4041
          k = 01708a9671189ec8df2bd458d65941b0950caffa89518baf
              2c70322248724bae51947d397e4dbe727dff05a2b532d65a
              1a64619ed0dfdbfedd72a37468a30e46f99b
          r = 01e6b8577abdfe9c85e67f11fbb03961e6ba56f5f007316e
              9a2d00a58059e4a01c405bacff0c03935744d40750765f4b
              ab19347b5d414ea0f9f343a906500d1d641a
          s = 017d0765baa794b51f466f0c1d2fd0f297a468ee95973166
              0a8a9416c8b7b619ee10bea091e0df9bdfea51226ca6278a
              e37af78863961037c81e06b4a21ce0a7f736
~~~~~~~~~~~~~~~~~~~~~~~


# Implementation Status {#impl}
{:removeInRFC="true"}

This section lists known implementations as of December 2026, as proposed in {{RFC7942}}. The information is based on the source code and has not been verified by the implementers.

Implementations of the constructions in this document:

* Go {{Go-ECDSA}}, version 1.27: The standard library uses Hedged ECDSA as specified in {{HedgedECDSA}} by default for P-224, P-256, P-384, and P-521, and reproduces the test vectors with SHA-256, SHA-384, and SHA-512 in {{test}}. The public signing function takes a hash value as input and always uses HMAC with SHA-512, see {{otherhash}}. Ed25519 signing is deterministic.
* MySuiteA {{MySuiteA}}: C implementation by Danny Niu of Hedged EdDSA and Hedged ECDSA. It reproduces the EdDSA test vectors and the ECDSA test vectors for P-256 with SHA-256, P-384 with SHA-384, and P-256 with SHAKE128.
* Ericsson: Python implementation of Hedged EdDSA and Hedged ECDSA, including the variants with SHAKE and KMAC. It was used to generate the test vectors in {{test}}.
* rusty_mill {{rusty_mill}}: Rust implementation of Hedged ECDSA for P-256 and P-384.
* scytale {{scytale}}: Rust implementation of Hedged ECDSA and Hedged EdDSA. Signing with Ed448 uses a Z of 32 octets and does not match the test vectors.

Implementations of other hedged constructions, which do not match the test vectors in this document:

* Apple corecrypto {{corecrypto}}: Signing with Ed25519 and Ed448 is hedged by default, based on an earlier version of this document {{Mattsson-04}}. No attacks on that construction are known. It was later replaced by the construction in {{HedgedEdDSA}}.
* libsodium {{libSodium}}: Hedged Ed25519 is available as a compile-time option.
* noble-curves {{noble-curves}}: Hedged ECDSA is available as an option, using Section 3.6 of {{RFC6979}}.
* OpenSSL {{OpenSSL13a}} {{OpenSSL13b}}: By default, ECDSA nonces are generated from the private key, the message digest, and randomness.

# Change log
{:removeInRFC="true" numbered="false"}

Changes from -05 to -06:

* Added test vectors for Hedged EdDSA and Hedged ECDSA.
* Added a derandomized signing interface with Z as an explicit input, and an explanation of the length of Z.
* Added section on algorithm names and identifiers. No new identifiers are defined.
* Added an appendix on implementation status.
* Clarified the use of KMAC: the output length is in bits and is now called maclen, as hlen is the length of h1 in RFC 6979, and the lengths of K and V and the block size for the zero padding are stated.
* Added a section on security properties.
* Moved the recommendation of Hedged EdDSA for new deployments to the introduction.
* Clarified that HMAC can use another hash function when the signing interface takes a hash value as input, as in RFC 6979.
* Removed the option to use HMAC with SHAKE, which was not defined. KMAC is recommended, and HMAC with another hash function is allowed.
* Made the statement on reuse of Z more precise, and removed the statement that different signatures over equal messages prevent information leakage.
* Added IANA considerations.
* Moved the requirements on Z to the section on the signing interface and changed SHALL to MUST.
* Shortened the list of RFCs that recommend deterministic signatures, and removed the statement on alignment between IETF, NIST, and BSI.
* Updated the FIPS 204 reference to the final version and removed unused references.
* Added Danny Niu as author.
* Restructured the document: the introduction now starts with what the document does, subsections were added to the introduction, the Hedged ECDSA section, and the security considerations, and the test vectors are in an appendix.
* Editorial changes.

Changes from -04 to -05:

* Changed Hedged EdDSA to the construction suggested by Bernstein, where prefix is hashed with Z before use.
* Changed the KMAC output length to 8 · ⌈qlen / 8⌉.
* Clarified that the number of zeroes in the padding is non-negative and the smallest possible.
* Described Z as the combination of entropy_input and nonce in HMAC_DRBG.
* Updated security considerations.
* Editorial changes.

Changes from -03 to -04:

* Resubmission

Changes from -02 to -03:

* Same randomness Z in step d and f to align with HMAC_DRBG.
* Changed Hedged EdDSA order to 0x00 \|\| Z \|\| dom2(F, C) instead of dom2(F, C) \|\| Z. This avoids collisions with RFC 8032 and aligns with Bernstein's recommendation to put Z before the context.
* Changed KMAC output length recommendations to avoid multiple invocations.
* Updates some text to align with the hedged signatures/signing terminology.
* Added more description about the construction.
* Editorial changes.

Changes from -01 to -02:

* Different names Zd and Zf for the randomness in ECDSA.
* Added empty test vector section as TODO.

Changes from -00 to -01:

* Changed terminology to hedged signatures/signing.
* Added reference to the FIPS 204 (ML-DSA) where hedged signatures are the default.
* Added a second 000... padding that separates the context from the prefix, aligning with BSI recommendations.
* Added note that Z in step f is not reused from step d.
* Added note on "internal octet" is 0x01 from RFC 6979.
* Removed incorrect statement that context fit in first block.
* Added more description about the construction.
* Moved "For discussion" section to GitHub issue.
* Editorial changes.

# Acknowledgments
{:numbered="false"}

The authors would like to thank
{{{Tony Arcieri}}},
{{{Daniel J. Bernstein}}},
{{{Uri Blumenthal}}},
{{{Carsten Bormann}}},
{{{Dan Brown}}},
{{{Taylor R Campbell}}},
{{{Quynh Dang}}},
{{{Håkan Englund}}},
{{{Janos Follath}}},
{{{Phillip Hallam-Baker}}},
{{{Sönke Jendral}}},
{{{Simon Josefsson}}},
{{{Alicja Kario}}},
{{{Chelsea Komlo}}},
{{{Niklas Lindskog}}},
{{{Ilari Liusvaara}}},
{{{Neil Madden}}},
{{{Natanael}}},
{{{Christopher Patton}}},
{{{Yolan Romailler}}},
{{{Jim Schaad}}},
{{{Ruggero Susella}}},
and {{{Filippo Valsorda}}}
for their valuable comments and feedback.
