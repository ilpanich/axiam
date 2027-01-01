/**
 * Shown under a key-algorithm choice while Ed25519 is selected (P-11): NIST
 * disallows it, like every curve below 384 bits, for new signatures after
 * 2027-12-31. The choice stays available until then.
 */
export function Ed25519Notice({ algorithm }: { algorithm: string }) {
  if (algorithm !== "Ed25519") return null;
  return (
    <p role="note" className="text-xs text-amber-500">
      NIST disallows Ed25519 for new signatures after 2027-12-31. Choose it only
      for a key that will be replaced before then.
    </p>
  );
}
