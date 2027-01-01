/**
 * The RFC 8707 `resource` a sign-in request names: the service the token will be
 * for, in the consent page's words. The client chose the string, so it is text
 * in its own direction (`bdi`), never a link.
 */
export function RequestedResource({ resource }: { resource?: string }) {
  if (!resource) return null;
  return (
    <div className="text-sm">
      <p className="text-muted-foreground">It asks for access to this service</p>
      <p className="break-all font-mono text-foreground">
        <bdi>{resource}</bdi>
      </p>
    </div>
  );
}
