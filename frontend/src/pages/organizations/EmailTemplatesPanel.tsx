import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Loader2 } from "lucide-react";
import {
  emailTemplateService,
  parseTemplateErrors,
  TEMPLATE_KIND_LABELS,
  type EmailTemplateView,
  type TemplateFieldErrors,
  type TemplateScope,
  type TemplateSource,
  type TemplateTexts,
} from "@/services/emailTemplates";
import { getApiErrorMessage, redactSecrets, type ApiErrorData } from "@/lib/apiError";
import { usePermissions } from "@/hooks/usePermissions";
import { TenantPanelLoadError } from "./TenantPanelLoadError";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";

const SOURCE_LABELS: Record<TemplateSource, string> = {
  tenant: "This tenant",
  organization: "Organization",
  builtin: "Built-in",
};

const placeholder = (name: string) => `{{${name}}}`;

/**
 * The server's refusal split by field, read from the message itself: the
 * length limit `getApiErrorMessage` applies would cut off the later fields.
 * Each part is still redacted.
 */
function fieldErrors(err: unknown): TemplateFieldErrors | null {
  const message = (err as { response?: { data?: ApiErrorData } })?.response?.data
    ?.message;
  const parsed = message ? parseTemplateErrors(message) : null;
  if (!parsed) return null;
  return Object.fromEntries(
    Object.entries(parsed).map(([field, rule]) => [field, redactSecrets(rule)])
  );
}

/**
 * The editor of one kind. There is deliberately no preview: the texts are
 * markup an administrator typed, and this page neither renders nor loads any
 * of it.
 */
function TemplateEditor({
  scope,
  initial,
  onClose,
}: {
  scope: TemplateScope;
  initial: EmailTemplateView;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const { can } = usePermissions();
  const canWrite = can("email_config:write");
  const own = scope.level === "tenant" ? "tenant" : "organization";

  const [view, setView] = useState(initial);
  const [texts, setTexts] = useState<TemplateTexts>(initial);
  const [errors, setErrors] = useState<TemplateFieldErrors>({});
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [confirmReset, setConfirmReset] = useState(false);

  const { kind } = view;

  function setText(field: keyof TemplateTexts, value: string) {
    setTexts((prev) => ({ ...prev, [field]: value }));
    setSuccess("");
  }

  function show(next: EmailTemplateView) {
    setView(next);
    setTexts(next);
  }

  function changed() {
    void queryClient.invalidateQueries({
      queryKey: [
        scope.level === "tenant"
          ? "tenant-email-templates"
          : "org-email-templates",
      ],
    });
    // An organization's text is what its tenants inherit.
    void queryClient.invalidateQueries({
      queryKey: ["tenant-email-templates"],
    });
  }

  const save = useMutation({
    mutationFn: () =>
      emailTemplateService.set(scope, kind, {
        subject: texts.subject,
        html_body: texts.html_body,
        text_body: texts.text_body,
      }),
    onMutate: () => {
      setErrors({});
      setError("");
      setSuccess("");
    },
    onSuccess: (saved) => {
      show(saved);
      setSuccess("Saved.");
      changed();
    },
    onError: (err: unknown) => {
      const byField = fieldErrors(err);
      if (byField) setErrors(byField);
      else setError(getApiErrorMessage(err, "Failed to save the template."));
    },
  });

  const reset = useMutation({
    mutationFn: async () => {
      await emailTemplateService.reset(scope, kind);
      return emailTemplateService.get(scope, kind);
    },
    onSuccess: (inherited) => {
      setConfirmReset(false);
      setErrors({});
      setError("");
      show(inherited);
      setSuccess("The inherited texts apply again.");
      changed();
    },
    onError: (err: unknown) => {
      setConfirmReset(false);
      setError(getApiErrorMessage(err, "Failed to reset the template."));
    },
  });

  const id = `email-template-${kind}`;

  return (
    <form
      className="space-y-4 border-t border-primary/20 pt-4"
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate();
      }}
    >
      <div>
        <h3 className="text-sm font-medium text-foreground">
          {TEMPLATE_KIND_LABELS[kind]}
        </h3>
        <p className="text-xs text-muted-foreground">
          Current source: {SOURCE_LABELS[view.source]}
        </p>
      </div>

      <div className="text-xs text-muted-foreground space-y-1">
        <p>
          Placeholders:{" "}
          {view.placeholders.map((name) => (
            <code key={name} className="mr-2">
              {placeholder(name)}
            </code>
          ))}
        </p>
        {view.required_placeholders.length > 0 && (
          <p>
            Required in both bodies:{" "}
            {view.required_placeholders.map((name) => (
              <code key={name} className="mr-2">
                {placeholder(name)}
              </code>
            ))}
            In the HTML body it must be the whole address of a link:{" "}
            <code>{'<a href="{{action_url}}">'}</code>. As text it needs a space, a
            line break or a block element on both sides. Forms, event handlers, links
            other than <code>https</code>, <code>http</code> and <code>mailto</code>, and
            styles that load something (<code>url()</code>, <code>@font-face</code>), are
            refused; an <code>{"<img>"}</code> is not.
          </p>
        )}
      </div>

      <div className="space-y-2">
        <Label htmlFor={`${id}-subject`}>Subject</Label>
        <Input
          id={`${id}-subject`}
          value={texts.subject}
          disabled={!canWrite}
          error={errors.subject}
          onChange={(e) => setText("subject", e.target.value)}
        />
      </div>
      <div className="space-y-2">
        <Label htmlFor={`${id}-html`}>HTML body</Label>
        <Textarea
          id={`${id}-html`}
          rows={10}
          className="font-mono"
          spellCheck={false}
          value={texts.html_body}
          disabled={!canWrite}
          error={errors.html_body}
          onChange={(e) => setText("html_body", e.target.value)}
        />
      </div>
      <div className="space-y-2">
        <Label htmlFor={`${id}-text`}>Text body</Label>
        <Textarea
          id={`${id}-text`}
          rows={8}
          className="font-mono"
          spellCheck={false}
          value={texts.text_body}
          disabled={!canWrite}
          error={errors.text_body}
          onChange={(e) => setText("text_body", e.target.value)}
        />
      </div>

      {error && (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      )}
      {success && (
        <p role="status" className="text-sm text-emerald-400">
          {success}
        </p>
      )}

      <div className="flex flex-wrap gap-2">
        {canWrite && (
          <Button type="submit" disabled={save.isPending}>
            {save.isPending && <Loader2 size={14} className="animate-spin" />}
            Save template
          </Button>
        )}
        {canWrite && view.source === own && (
          <Button
            type="button"
            variant="outline"
            onClick={() => setConfirmReset(true)}
          >
            Reset to inherited
          </Button>
        )}
        <Button type="button" variant="ghost" onClick={onClose}>
          Close
        </Button>
      </div>

      <ConfirmDialog
        open={confirmReset}
        onClose={() => setConfirmReset(false)}
        onConfirm={() => reset.mutate()}
        isLoading={reset.isPending}
        title="Reset to the inherited text?"
        description="The stored texts of this mail are deleted at this level."
        confirmLabel="Reset"
      />
    </form>
  );
}

function EmailTemplatesPanel({
  scope,
  tenantName,
}: {
  scope: TemplateScope;
  tenantName?: string;
}) {
  const [open, setOpen] = useState<EmailTemplateView | null>(null);
  const { data, isLoading, isError, error } = useQuery({
    queryKey:
      scope.level === "tenant"
        ? ["tenant-email-templates", scope.tenantId]
        : ["org-email-templates", scope.orgId],
    queryFn: () => emailTemplateService.list(scope),
  });

  if (isLoading) {
    return (
      <div className="glass-card animate-pulse space-y-3" aria-busy="true">
        <div className="h-4 bg-white/10 rounded w-1/3" />
        <div className="h-4 bg-white/10 rounded w-1/2" />
      </div>
    );
  }

  if (isError && scope.level === "tenant") {
    return (
      <TenantPanelLoadError
        error={error}
        tenantId={scope.tenantId}
        tenantName={tenantName}
        what="mail templates"
      />
    );
  }

  return (
    <section className="glass-card max-w-2xl space-y-4">
      <div>
        <h2 className="text-base font-medium text-foreground">
          Mail Templates
        </h2>
        <p className="text-sm text-muted-foreground">
          {scope.level === "tenant"
            ? "A mail this tenant has not replaced uses the organization\u2019s text, or else the built-in one."
            : "A mail replaced here applies to every tenant that has not replaced it itself."}
        </p>
      </div>

      {isError || !Array.isArray(data) ? (
        <p role="alert" className="text-sm text-destructive">
          Could not load the mail templates. Try again, and if it persists check
          the server logs.
        </p>
      ) : (
        <ul className="divide-y divide-primary/10">
          {data.map((template) => (
            <li
              key={template.kind}
              className="flex items-center justify-between gap-3 py-2"
            >
              <span className="text-sm text-foreground">
                {TEMPLATE_KIND_LABELS[template.kind] ?? template.kind}
              </span>
              <span className="ml-auto text-xs text-muted-foreground">
                {SOURCE_LABELS[template.source]}
              </span>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                aria-label={`Edit ${TEMPLATE_KIND_LABELS[template.kind]}`}
                onClick={() => setOpen(template)}
              >
                Edit
              </Button>
            </li>
          ))}
        </ul>
      )}

      {open && (
        <TemplateEditor
          key={open.kind}
          scope={scope}
          initial={open}
          onClose={() => setOpen(null)}
        />
      )}
    </section>
  );
}

export function OrgEmailTemplatesPanel({ orgId }: { orgId: string }) {
  return <EmailTemplatesPanel scope={{ level: "organization", orgId }} />;
}

export function TenantEmailTemplatesPanel({
  tenantId,
  tenantName,
}: {
  tenantId: string;
  tenantName?: string;
}) {
  return (
    <EmailTemplatesPanel
      scope={{ level: "tenant", tenantId }}
      tenantName={tenantName}
    />
  );
}
