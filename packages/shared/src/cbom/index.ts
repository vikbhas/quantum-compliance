/**
 * Minimal CycloneDX 1.6 types for a Cryptography Bill of Materials (CBOM).
 * Only the subset QuantumReady emits is modelled. Spec: https://cyclonedx.org/docs/1.6/json/
 * The cbom-export feature will add builders and schema validation on top of these types.
 */

export type CryptoAssetType = "algorithm" | "certificate" | "protocol" | "related-crypto-material";

export type CryptoPrimitive =
  | "drbg" | "mac" | "block-cipher" | "stream-cipher" | "signature" | "hash"
  | "pke" | "xof" | "kdf" | "key-agree" | "kem" | "ae" | "combiner" | "other" | "unknown";

export interface AlgorithmProperties {
  primitive?: CryptoPrimitive;
  parameterSetIdentifier?: string;
  curve?: string;
  executionEnvironment?: "software-plain-ram" | "software-encrypted-ram" | "software-tee" | "hardware" | "other" | "unknown";
  implementationPlatform?: string;
  certificationLevel?: string[];
  mode?: string;
  padding?: string;
  cryptoFunctions?: string[];
  classicalSecurityLevel?: number;
  /** NIST post-quantum security category 0-6; 0 = not quantum-safe. */
  nistQuantumSecurityLevel?: number;
}

export interface CertificateProperties {
  subjectName?: string;
  issuerName?: string;
  notValidBefore?: string;
  notValidAfter?: string;
  signatureAlgorithmRef?: string;
  subjectPublicKeyRef?: string;
  certificateFormat?: string;
  certificateExtension?: string;
}

export interface ProtocolProperties {
  type?: "tls" | "ssh" | "ipsec" | "ike" | "sstp" | "wpa" | "other" | "unknown";
  version?: string;
  cipherSuites?: { name?: string; algorithms?: string[]; identifiers?: string[] }[];
  cryptoRefArray?: string[];
}

export interface CryptoProperties {
  assetType: CryptoAssetType;
  algorithmProperties?: AlgorithmProperties;
  certificateProperties?: CertificateProperties;
  protocolProperties?: ProtocolProperties;
  oid?: string;
}

export interface CbomComponent {
  type: "cryptographic-asset" | "library" | "application";
  "bom-ref": string;
  name: string;
  version?: string;
  purl?: string;
  cryptoProperties?: CryptoProperties;
  evidence?: { occurrences?: { location: string; line?: number }[] };
}

export interface CbomDependency {
  ref: string;
  dependsOn?: string[];
  provides?: string[];
}

export interface CycloneDxCbom {
  bomFormat: "CycloneDX";
  specVersion: "1.6";
  serialNumber?: string;
  version: number;
  metadata?: {
    timestamp?: string;
    tools?: { components?: { type: "application"; name: string; version?: string }[] };
    component?: { type: "application"; name: string; "bom-ref"?: string };
  };
  components: CbomComponent[];
  dependencies?: CbomDependency[];
}
