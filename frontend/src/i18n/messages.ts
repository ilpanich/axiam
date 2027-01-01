/**
 * The message catalogue for the authentication surface (W5,
 * `claude_dev/basic-op-gap-plan.md` §4.6).
 *
 * # Why a typed catalogue and not a library
 *
 * `ui_locales` is an *authentication-request* parameter, so the pages it can
 * reach are the sign-in page, the reauthentication and step-up prompts W3 and
 * W4 added, and their error and validation messages. That is a closed set of a
 * few dozen strings, and for a set that size a runtime i18n framework buys one
 * thing — a missing-key fallback — and charges a dependency, a provider, an
 * async bundle loader and a class of bug where the fallback quietly ships
 * English to somebody who asked for Italian.
 *
 * A hand-rolled catalogue inverts that. {@link MessageKey} is derived from the
 * English bundle, and every other bundle is declared `Record<MessageKey,
 * string>`, so a missing Italian string is a **compile error** and a stray
 * extra key is one too. There is no fallback because there is nothing to fall
 * back from. `frontend/src/i18n/messages.test.ts` asserts the same property at
 * runtime as belt-and-braces, which is worth having only because it would also
 * catch a future `as any` that switched the compile-time check off.
 *
 * If a later wave needs plurals, dates or gendered agreement, that is the
 * point at which `react-i18next` earns its keep. None of these strings need
 * any of it.
 *
 * # The admin console is out of scope, deliberately
 *
 * `ui_locales` cannot reach the console: it is a parameter on
 * `/oauth2/authorize`, and the console is behind a session the authorization
 * endpoint has already established. Translating it here would be a much larger
 * change, unreviewable in one wave, and justified by no parameter. The layer
 * is built so the console *can* adopt it later — nothing in {@link useMessages}
 * knows it is being used by a sign-in page — but this wave translates the
 * authentication surface and only that.
 *
 * # Invariant 4 lives in the English bundle
 *
 * Every English string here is the string the page rendered before W5,
 * character for character — the ellipses, the em dashes, the `...` that is
 * three periods rather than `…`. A client on the `ignore` lane is forwarded no
 * locale, renders {@link DEFAULT_LOCALE}, and must therefore produce a page
 * byte-identical to today's. Improving a piece of English copy here would be a
 * silent behaviour change for every relying party that exists, so if one of
 * these strings should read better, that is its own change with its own diff.
 */

import { DEFAULT_LOCALE, type Locale, LOCALES } from "./locales";

/**
 * The English bundle, and the definition of the key set.
 *
 * `as const` so {@link MessageKey} is the union of these names rather than
 * `string` — which is what makes every other bundle exhaustively checked.
 */
const en = {
  // ─── Notices ────────────────────────────────────────────────────────────
  bootstrapNotice: "Admin account created. Sign in to continue.",
  loopBlocked:
    "The application you are signing in to keeps asking you to " +
    "authenticate again. Something is misconfigured — please close this " +
    "page and contact the administrator of that application.",
  reauthNotice: "Please sign in again to continue.",
  reauthNoticeMfa:
    "The application you are signing in to requires multi-factor authentication. Please sign in again and complete your second factor.",

  // ─── Errors ─────────────────────────────────────────────────────────────
  authenticationError: "Authentication error. Please sign in again.",
  ssoStartFailed: "Could not start sign-in with {provider}. Please try again.",
  orgSlugRequired: "Please enter your organization slug.",
  credentialsRequired: "Please enter your username and password.",
  opaqueUnsupported:
    "This browser cannot use the OPAQUE settings the server asked for, so your password was not sent. Please reload the page, or contact your administrator.",
  opaqueRequired:
    "This organization requires OPAQUE sign-in, which this browser could not complete. Please update your browser or contact your administrator.",
  securityRejected:
    "Request rejected for security reasons. Please refresh the page and try again.",
  invalidCredentials: "Invalid credentials. Please try again.",
  totpLengthRequired: "Please enter the 6-digit code from your authenticator app.",
  invalidMfaCode: "Invalid or expired MFA code.",

  // ─── WebAuthn failures ──────────────────────────────────────────────────
  //
  // The same five `WebauthnFailure` kinds `@/services/webauthn` classifies,
  // with the same English copy. The service keeps its own English-only
  // `webauthnErrorMessage` for the admin console, which this wave does not
  // translate; the sign-in page maps the classified kind to a key here.
  webauthnCancelled: "The request was cancelled or timed out. You can try again.",
  webauthnAlreadyRegistered:
    "This device is already registered on your account. Try a different device, or remove the existing one first.",
  webauthnTimeout: "The request timed out before it completed. Please try again.",
  webauthnUnsupported:
    "This browser or device cannot be used for passkeys. Try a different browser, or use another sign-in method.",
  webauthnUnknown: "Something went wrong setting up this device. Please try again.",

  // ─── Step 1: workspace ──────────────────────────────────────────────────
  workspaceLegend: "Select your workspace",
  workspaceHelp:
    "Enter your organization to continue. Add a tenant only if your account belongs to one.",
  orgSlugLabel: "Organization slug",
  orgSlugPlaceholder: "my-organization",
  tenantSlugLabel: "Tenant slug",
  optionalSuffix: "(optional)",
  tenantSlugPlaceholder: "Leave blank to sign in at organization level",
  tenantSlugHelp:
    "Organization-level accounts — including the administrator created at setup — leave this blank. Tenant accounts must name their tenant.",
  continueAction: "Continue",

  // ─── Step 2: credentials ────────────────────────────────────────────────
  signInHeading: "Sign in",
  workspaceSummaryLabel: "Workspace:",
  organizationScopeSuffix: "(organization)",
  usernameLabel: "Username or email",
  usernamePlaceholder: "username or email",
  passwordLabel: "Password",
  forgotPassword: "Forgot password?",
  backAction: "Back",
  signInAction: "Sign in",
  cancelAuthorizationAction: "Cancel",
  signingIn: "Signing in...",
  orSeparator: "or",
  ssoRedirecting: "Redirecting to {provider}…",
  ssoChooseAnother: "Choose another way to sign in",
  passkeySignIn: "Sign in with a passkey",
  waitingForDevice: "Waiting for your device…",

  // ─── Step 3: second factor ──────────────────────────────────────────────
  mfaHeading: "Two-factor authentication",
  mfaPrompt: "Enter the 6-digit code from your authenticator app.",
  mfaCodeLabel: "Authentication code",
  mfaPasskeyAction: "Use a passkey or security key instead",
  verifyAction: "Verify",
  verifying: "Verifying...",
  // ─── Consent (W7, X7 G8) ────────────────────────────────────────────────
  consentCrumb: "Share your details",
  consentClientCrumb: "Allow an application",
  consentHeading: "Share your details?",
  consentIntro:
    "{client} is asking to see some of your details. Nothing is shared unless you allow it.",
  consentPhone: "Your telephone number",
  consentAddress: "Your postal address",
  // A client that registered itself (DCR, or a client metadata URL).
  consentClientHeading: "Allow this application to act for you?",
  consentClientIntro:
    "An application asks for access to your account. It gets access only if you allow it. It calls itself:",
  consentClientUnverified:
    "This application registered itself. Your administrator has not verified it.",
  consentAppName: "Application name",
  consentNameUnchecked: "Nobody has checked this name. Check the address you return to.",
  consentAppId: "Identifier",
  consentReturnsTo: "After you answer, you go back to",
  consentReturnsToOneOf: "After you answer, you go back to one of these",
  consentResource: "It asks for access to this service",
  consentNameUnavailable: "The name of this application could not be loaded. Treat it as unverified.",
  consentClientReach:
    "Allowing it also lets it use this sign-in service in your name, with the permissions you have here. The list below does not limit that.",
  consentClientScopes: "It asks for:",
  consentClientNoScopes:
    "It asks for no specific permission, only to act for you.",
  consentClientWithdrawNote:
    "You can withdraw this later from Privacy & Data. The application then loses its access and has to ask you again; an access token it already holds works until it expires.",
  consentScopeOpenid: "To recognise you and sign you in",
  consentScopeProfile: "Your name and username",
  consentScopeEmail: "Your email address",
  consentScopeRoles: "The roles you hold here",
  consentScopeOther: "The permission “{scope}”",
  consentWithdrawNote:
    "You can withdraw this at any time from Privacy & Data, and it takes effect immediately.",
  consentAllowAction: "Allow",
  consentDenyAction: "Not now",
  consentSaving: "Saving...",
  consentFailed: "Could not record your answer. Please try again.",
  consentNothingToDo:
    "There is nothing to decide here. You can close this page.",

  // ─── Linking at sign-in ─────────────────────────────────────────────────
  linkOfferLoading: "Checking your sign-in…",
  linkOfferHeading: "You already have an account",
  linkOfferIntro: "An account with the address {email} exists here. Sign in to it once, and {provider} will be linked to it. Next time you can sign in with {provider}.",
  linkOfferAccount: "{provider} account to be linked:",
  linkOfferReported: "{account}, reported by {provider}",
  linkOfferReportedBy: "reported by {provider}",
  linkOfferNotYours: "Is this not your {provider} account? Choose \"Do not link {provider}\".",
  linkOfferAnyWay: "You can sign in any way you already use: password, passkey, or another provider.",
  linkOfferNeverCreated: "You never created an account here? Do not guess a password. Ask your administrator.",
  linkOfferDecline: "Do not link {provider}",
  linkOfferSubmit: "Sign in and link {provider}",
  linkOfferLoadFailed: "Your sign-in with the provider could not be checked. Try again, or continue without linking.",
  linkOfferRetry: "Try again",
  linkOfferContinueWithout: "Continue without linking",
  linkOfferExpired: "This took too long. Sign in with {provider} again.",
  linkOfferLinked: "{provider} is now linked to your account. You can remove it in your profile.",
  linkOfferNotLinked: "You are signed in, but {provider} was not linked. Try again with {provider}, or link it in your profile.",
  linkOfferContinue: "Continue",
  linkOfferOtherAccount: "You signed in as {username}. That is not the account with the address {email}, so {provider} was not linked.",
  linkOfferContinueAs: "Continue as {username}",
  linkOfferSwitch: "Sign in to the other account",
  linkOfferConfirmWith: "Confirm with {provider}",
  linkOfferConfirmStartFailed: "Could not start confirming with {provider}.",
  linkOfferStorageBlocked: "Your browser is blocking this site's storage, which is needed to finish after you sign in again.",
  linkOfferConfirmFailed: "{provider} could not confirm your sign-in, so nothing was linked.",
  linkOfferYourProvider: "your provider",
  linkOfferPasswordPrompt: "Confirm with your password to link {provider} to your account.",
  linkOfferPasswordSubmit: "Link {provider}",
  linkOfferFactorPrompt: "Confirm with your second factor to link {provider} to your account.",
  linkOfferFactorFailed: "Your second factor could not be read. Please try again.",
  secondFactorCodeLabel: "Code from your authenticator app",
  secondFactorCodeHelp: "Each code works once. If you have just used one, wait for the next.",
  secondFactorOrKey: "Leave the code empty to use your passkey or security key.",
  secondFactorKeyOnly: "You will be asked for your passkey or security key.",
  linkOfferUnreachable: "{provider} could not be linked just now. Try again, or continue without linking.",
  linkOfferOtherAccountUnnamed: "You are signed in as {username}, which is not the account {provider} is to be linked to.",
  linkOfferAnotherIdentity: "You signed in at {provider} with another account than the one linked here, so nothing was linked. Try again with the linked account.",
  linkOfferSessionEnded: "Your session has ended. Sign in again to finish linking {provider}.",
  linkOfferSignInAgain: "Sign in again",
  linkOfferManaged: "Your organization manages your sign-in providers, so nothing was linked. An administrator can remove one, or invite you to link another.",
} as const;

/** Every message the authentication surface can render. */
export type MessageKey = keyof typeof en;

/** One complete translation. Nothing may be missing and nothing may be extra. */
export type Bundle = Record<MessageKey, string>;

/**
 * Italian. Informal register (`tu`), which is the convention for Italian
 * product UI; "tenant", "passkey", "slug", "MFA" and "OPAQUE" are kept as they
 * are, because they are the product's own vocabulary and appear in URLs and in
 * the documentation the operator reads.
 */
const it: Bundle = {
  bootstrapNotice: "Account amministratore creato. Accedi per continuare.",
  loopBlocked:
    "L'applicazione a cui stai accedendo continua a chiederti di autenticarti di nuovo. C'è un errore di configurazione: chiudi questa pagina e contatta l'amministratore di quell'applicazione.",
  reauthNotice: "Accedi di nuovo per continuare.",
  reauthNoticeMfa:
    "L'applicazione a cui stai accedendo richiede l'autenticazione a più fattori. Accedi di nuovo e completa il secondo fattore.",

  authenticationError: "Errore di autenticazione. Accedi di nuovo.",
  ssoStartFailed: "Impossibile avviare l'accesso con {provider}. Riprova.",
  orgSlugRequired: "Inserisci lo slug della tua organizzazione.",
  credentialsRequired: "Inserisci nome utente e password.",
  opaqueUnsupported:
    "Questo browser non può usare le impostazioni OPAQUE richieste dal server, quindi la password non è stata inviata. Ricarica la pagina o contatta l'amministratore.",
  opaqueRequired:
    "Questa organizzazione richiede l'accesso OPAQUE, che questo browser non è riuscito a completare. Aggiorna il browser oppure contatta l'amministratore.",
  securityRejected:
    "Richiesta rifiutata per motivi di sicurezza. Ricarica la pagina e riprova.",
  invalidCredentials: "Credenziali non valide. Riprova.",
  totpLengthRequired:
    "Inserisci il codice a 6 cifre della tua app di autenticazione.",
  invalidMfaCode: "Codice MFA non valido o scaduto.",

  webauthnCancelled: "La richiesta è stata annullata o è scaduta. Puoi riprovare.",
  webauthnAlreadyRegistered:
    "Questo dispositivo è già registrato sul tuo account. Prova con un altro dispositivo oppure rimuovi prima quello esistente.",
  webauthnTimeout: "La richiesta è scaduta prima di essere completata. Riprova.",
  webauthnUnsupported:
    "Questo browser o dispositivo non può essere usato con le passkey. Prova con un altro browser oppure usa un altro metodo di accesso.",
  webauthnUnknown:
    "Si è verificato un problema durante la configurazione di questo dispositivo. Riprova.",

  workspaceLegend: "Seleziona la tua area di lavoro",
  workspaceHelp:
    "Inserisci la tua organizzazione per continuare. Aggiungi un tenant solo se il tuo account ne fa parte.",
  orgSlugLabel: "Slug dell'organizzazione",
  orgSlugPlaceholder: "la-mia-organizzazione",
  tenantSlugLabel: "Slug del tenant",
  optionalSuffix: "(facoltativo)",
  tenantSlugPlaceholder: "Lascia vuoto per accedere a livello di organizzazione",
  tenantSlugHelp:
    "Gli account a livello di organizzazione — compreso l'amministratore creato durante la configurazione iniziale — lasciano questo campo vuoto. Gli account di tenant devono indicare il proprio tenant.",
  continueAction: "Continua",

  signInHeading: "Accedi",
  workspaceSummaryLabel: "Area di lavoro:",
  organizationScopeSuffix: "(organizzazione)",
  usernameLabel: "Nome utente o email",
  usernamePlaceholder: "nome utente o email",
  passwordLabel: "Password",
  forgotPassword: "Password dimenticata?",
  backAction: "Indietro",
  signInAction: "Accedi",
  cancelAuthorizationAction: "Annulla",
  signingIn: "Accesso in corso...",
  orSeparator: "oppure",
  ssoRedirecting: "Reindirizzamento a {provider}…",
  ssoChooseAnother: "Scegli un altro modo per accedere",
  passkeySignIn: "Accedi con una passkey",
  waitingForDevice: "In attesa del tuo dispositivo…",

  mfaHeading: "Autenticazione a due fattori",
  mfaPrompt: "Inserisci il codice a 6 cifre della tua app di autenticazione.",
  mfaCodeLabel: "Codice di autenticazione",
  mfaPasskeyAction: "Usa invece una passkey o una chiave di sicurezza",
  verifyAction: "Verifica",
  verifying: "Verifica in corso...",
  consentCrumb: "Condividi i tuoi dati",
  consentClientCrumb: "Autorizza un'applicazione",
  consentHeading: "Vuoi condividere i tuoi dati?",
  consentIntro:
    "{client} chiede di vedere alcuni dei tuoi dati. Nulla viene condiviso se non lo consenti.",
  consentPhone: "Il tuo numero di telefono",
  consentAddress: "Il tuo indirizzo postale",
  consentClientHeading: "Consentire a questa applicazione di agire per te?",
  consentClientIntro:
    "Un'applicazione chiede di accedere al tuo account. Ottiene l'accesso solo se lo consenti. Si identifica così:",
  consentClientUnverified:
    "Questa applicazione si è registrata da sola. Il tuo amministratore non l'ha verificata.",
  consentAppName: "Nome dell'applicazione",
  consentNameUnchecked: "Nessuno ha verificato questo nome. Controlla l'indirizzo a cui torni.",
  consentAppId: "Identificativo",
  consentReturnsTo: "Dopo la risposta torni a",
  consentReturnsToOneOf: "Dopo la risposta torni a uno di questi indirizzi",
  consentResource: "Chiede l'accesso a questo servizio",
  consentNameUnavailable: "Impossibile caricare il nome di questa applicazione. Considerala non verificata.",
  consentClientReach:
    "Se lo consenti, potrà anche usare questo servizio di accesso a tuo nome, con le autorizzazioni che hai qui. L'elenco qui sotto non lo limita.",
  consentClientScopes: "Chiede:",
  consentClientNoScopes: "Non chiede permessi specifici, solo di agire per te.",
  consentClientWithdrawNote:
    "Puoi revocare il consenso in seguito da Privacy e dati. L'applicazione perderà allora l'accesso e dovrà chiedertelo di nuovo; un token di accesso che possiede già resta valido fino alla scadenza.",
  consentScopeOpenid: "Di riconoscerti e farti accedere",
  consentScopeProfile: "Il tuo nome e il tuo nome utente",
  consentScopeEmail: "Il tuo indirizzo email",
  consentScopeRoles: "I ruoli che hai qui",
  consentScopeOther: "Il permesso “{scope}”",
  consentWithdrawNote:
    "Puoi revocare il consenso in qualsiasi momento da Privacy e dati, con effetto immediato.",
  consentAllowAction: "Consenti",
  consentDenyAction: "Non ora",
  consentSaving: "Salvataggio in corso...",
  consentFailed: "Non è stato possibile registrare la tua risposta. Riprova.",
  consentNothingToDo: "Non c'è nulla da decidere qui. Puoi chiudere questa pagina.",

  // ─── Linking at sign-in ─────────────────────────────────────────────────
  linkOfferLoading: "Verifica dell'accesso in corso…",
  linkOfferHeading: "Hai già un account",
  linkOfferIntro: "Qui esiste un account con l'indirizzo {email}. Accedi una volta e {provider} verrà collegato. La prossima volta potrai accedere con {provider}.",
  linkOfferAccount: "Account {provider} da collegare:",
  linkOfferReported: "{account}, secondo {provider}",
  linkOfferReportedBy: "secondo {provider}",
  linkOfferNotYours: "Non è il tuo account {provider}? Scegli \"Non collegare {provider}\".",
  linkOfferAnyWay: "Puoi accedere in qualsiasi modo usi già: password, passkey o un altro provider.",
  linkOfferNeverCreated: "Non hai mai creato un account qui? Non provare a indovinare una password. Chiedi al tuo amministratore.",
  linkOfferDecline: "Non collegare {provider}",
  linkOfferSubmit: "Accedi e collega {provider}",
  linkOfferLoadFailed: "Non è stato possibile verificare l'accesso con il provider. Riprova oppure continua senza collegare.",
  linkOfferRetry: "Riprova",
  linkOfferContinueWithout: "Continua senza collegare",
  linkOfferExpired: "È passato troppo tempo. Accedi di nuovo con {provider}.",
  linkOfferLinked: "{provider} è ora collegato al tuo account. Puoi rimuoverlo nel tuo profilo.",
  linkOfferNotLinked: "Hai effettuato l'accesso, ma {provider} non è stato collegato. Riprova con {provider} oppure collegalo dal tuo profilo.",
  linkOfferContinue: "Continua",
  linkOfferOtherAccount: "Hai effettuato l'accesso come {username}. Non è l'account con l'indirizzo {email}, quindi {provider} non è stato collegato.",
  linkOfferContinueAs: "Continua come {username}",
  linkOfferSwitch: "Accedi all'altro account",
  linkOfferConfirmWith: "Conferma con {provider}",
  linkOfferConfirmStartFailed: "Impossibile avviare la conferma con {provider}.",
  linkOfferStorageBlocked: "Il browser blocca l'archiviazione di questo sito, necessaria per completare dopo il nuovo accesso.",
  linkOfferConfirmFailed: "{provider} non ha potuto confermare l'accesso, quindi nulla è stato collegato.",
  linkOfferYourProvider: "il tuo provider",
  linkOfferPasswordPrompt: "Conferma con la tua password per collegare {provider} al tuo account.",
  linkOfferPasswordSubmit: "Collega {provider}",
  linkOfferFactorPrompt:
    "Conferma con il tuo secondo fattore per collegare {provider} al tuo account.",
  linkOfferFactorFailed: "Non è stato possibile leggere il secondo fattore. Riprova.",
  secondFactorCodeLabel: "Codice della tua app di autenticazione",
  secondFactorCodeHelp:
    "Ogni codice vale una sola volta. Se ne hai appena usato uno, attendi il successivo.",
  secondFactorOrKey: "Lascia vuoto il codice per usare la passkey o la chiave di sicurezza.",
  secondFactorKeyOnly: "Ti verrà chiesta la passkey o la chiave di sicurezza.",
  linkOfferUnreachable: "Al momento non è stato possibile collegare {provider}. Riprova oppure continua senza collegare.",
  linkOfferOtherAccountUnnamed: "Hai effettuato l'accesso come {username}, che non è l'account a cui collegare {provider}.",
  linkOfferAnotherIdentity: "Hai effettuato l'accesso a {provider} con un account diverso da quello collegato qui, quindi nulla è stato collegato. Riprova con l'account collegato.",
  linkOfferSessionEnded: "La sessione è terminata. Accedi di nuovo per completare il collegamento di {provider}.",
  linkOfferSignInAgain: "Accedi di nuovo",
  linkOfferManaged: "I tuoi provider di accesso sono gestiti dalla tua organizzazione, quindi nulla è stato collegato. Un amministratore può rimuoverne uno o invitarti a collegarne un altro.",
};

/**
 * French. Formal register (`vous`), the convention for French product UI.
 * "Passkey" is rendered *clé d'accès*, which is what Apple and Google ship in
 * French; "tenant" and "slug" are kept.
 */
const fr: Bundle = {
  bootstrapNotice: "Compte administrateur créé. Connectez-vous pour continuer.",
  loopBlocked:
    "L'application à laquelle vous vous connectez vous demande sans cesse de vous authentifier à nouveau. Quelque chose est mal configuré : veuillez fermer cette page et contacter l'administrateur de cette application.",
  reauthNotice: "Veuillez vous reconnecter pour continuer.",
  reauthNoticeMfa:
    "L'application à laquelle vous vous connectez exige une authentification multifacteur. Veuillez vous reconnecter et valider votre second facteur.",

  authenticationError: "Erreur d'authentification. Veuillez vous reconnecter.",
  ssoStartFailed:
    "Impossible de démarrer la connexion avec {provider}. Veuillez réessayer.",
  orgSlugRequired: "Veuillez saisir le slug de votre organisation.",
  credentialsRequired:
    "Veuillez saisir votre nom d'utilisateur et votre mot de passe.",
  opaqueUnsupported:
    "Ce navigateur ne peut pas utiliser les paramètres OPAQUE demandés par le serveur ; votre mot de passe n'a donc pas été envoyé. Rechargez la page ou contactez votre administrateur.",
  opaqueRequired:
    "Cette organisation exige la connexion OPAQUE, que ce navigateur n'a pas pu effectuer. Veuillez mettre à jour votre navigateur ou contacter votre administrateur.",
  securityRejected:
    "Demande rejetée pour des raisons de sécurité. Veuillez actualiser la page et réessayer.",
  invalidCredentials: "Identifiants invalides. Veuillez réessayer.",
  totpLengthRequired:
    "Veuillez saisir le code à 6 chiffres de votre application d'authentification.",
  invalidMfaCode: "Code MFA invalide ou expiré.",

  webauthnCancelled:
    "La demande a été annulée ou a expiré. Vous pouvez réessayer.",
  webauthnAlreadyRegistered:
    "Cet appareil est déjà enregistré sur votre compte. Essayez un autre appareil ou supprimez d'abord l'existant.",
  webauthnTimeout:
    "La demande a expiré avant d'aboutir. Veuillez réessayer.",
  webauthnUnsupported:
    "Ce navigateur ou cet appareil ne peut pas être utilisé avec les clés d'accès. Essayez un autre navigateur ou une autre méthode de connexion.",
  webauthnUnknown:
    "Un problème est survenu lors de la configuration de cet appareil. Veuillez réessayer.",

  workspaceLegend: "Sélectionnez votre espace de travail",
  workspaceHelp:
    "Saisissez votre organisation pour continuer. N'ajoutez un tenant que si votre compte en fait partie.",
  orgSlugLabel: "Slug de l'organisation",
  orgSlugPlaceholder: "mon-organisation",
  tenantSlugLabel: "Slug du tenant",
  optionalSuffix: "(facultatif)",
  tenantSlugPlaceholder:
    "Laissez vide pour vous connecter au niveau de l'organisation",
  tenantSlugHelp:
    "Les comptes au niveau de l'organisation — y compris l'administrateur créé lors de l'installation — laissent ce champ vide. Les comptes de tenant doivent nommer leur tenant.",
  continueAction: "Continuer",

  signInHeading: "Connexion",
  workspaceSummaryLabel: "Espace de travail :",
  organizationScopeSuffix: "(organisation)",
  usernameLabel: "Nom d'utilisateur ou e-mail",
  usernamePlaceholder: "nom d'utilisateur ou e-mail",
  passwordLabel: "Mot de passe",
  forgotPassword: "Mot de passe oublié ?",
  backAction: "Retour",
  signInAction: "Se connecter",
  cancelAuthorizationAction: "Annuler",
  signingIn: "Connexion en cours...",
  orSeparator: "ou",
  ssoRedirecting: "Redirection vers {provider}…",
  ssoChooseAnother: "Choisir une autre méthode de connexion",
  passkeySignIn: "Se connecter avec une clé d'accès",
  waitingForDevice: "En attente de votre appareil…",

  mfaHeading: "Authentification à deux facteurs",
  mfaPrompt:
    "Saisissez le code à 6 chiffres de votre application d'authentification.",
  mfaCodeLabel: "Code d'authentification",
  mfaPasskeyAction: "Utiliser plutôt une clé d'accès ou une clé de sécurité",
  verifyAction: "Vérifier",
  verifying: "Vérification en cours...",
  consentCrumb: "Partager vos informations",
  consentClientCrumb: "Autoriser une application",
  consentHeading: "Partager vos informations ?",
  consentIntro:
    "{client} demande à consulter certaines de vos informations. Rien n'est partagé sans votre autorisation.",
  consentPhone: "Votre numéro de téléphone",
  consentAddress: "Votre adresse postale",
  consentClientHeading: "Autoriser cette application à agir pour vous ?",
  consentClientIntro:
    "Une application demande l'accès à votre compte. Elle ne l'obtient que si vous l'autorisez. Elle s'identifie ainsi :",
  consentClientUnverified:
    "Cette application s'est enregistrée elle-même. Votre administrateur ne l'a pas vérifiée.",
  consentAppName: "Nom de l'application",
  consentNameUnchecked: "Personne n'a vérifié ce nom. Vérifiez l'adresse à laquelle vous retournez.",
  consentAppId: "Identifiant",
  consentReturnsTo: "Après votre réponse, vous retournez à",
  consentReturnsToOneOf: "Après votre réponse, vous retournez à l'une de ces adresses",
  consentResource: "Elle demande l'accès à ce service",
  consentNameUnavailable: "Impossible de charger le nom de cette application. Considérez-la comme non vérifiée.",
  consentClientReach:
    "Si vous l'autorisez, elle peut aussi utiliser ce service de connexion en votre nom, avec les droits que vous y avez. La liste ci-dessous ne limite pas cet accès.",
  consentClientScopes: "Elle demande :",
  consentClientNoScopes:
    "Elle ne demande aucune autorisation particulière, seulement d'agir pour vous.",
  consentClientWithdrawNote:
    "Vous pouvez retirer cette autorisation plus tard depuis Confidentialité et données. L'application perd alors son accès et devra vous la redemander ; un jeton d'accès qu'elle détient déjà reste valable jusqu'à son expiration.",
  consentScopeOpenid: "À vous reconnaître et à vous connecter",
  consentScopeProfile: "Votre nom et votre nom d'utilisateur",
  consentScopeEmail: "Votre adresse e-mail",
  consentScopeRoles: "Les rôles que vous avez ici",
  consentScopeOther: "L'autorisation « {scope} »",
  consentWithdrawNote:
    "Vous pouvez retirer cette autorisation à tout moment depuis Confidentialité et données ; elle prend effet immédiatement.",
  consentAllowAction: "Autoriser",
  consentDenyAction: "Pas maintenant",
  consentSaving: "Enregistrement...",
  consentFailed: "Impossible d'enregistrer votre réponse. Veuillez réessayer.",
  consentNothingToDo: "Il n'y a rien à décider ici. Vous pouvez fermer cette page.",

  // ─── Linking at sign-in ─────────────────────────────────────────────────
  linkOfferLoading: "Vérification de votre connexion…",
  linkOfferHeading: "Vous avez déjà un compte",
  linkOfferIntro: "Un compte avec l'adresse {email} existe ici. Connectez-vous une fois et {provider} y sera associé. La prochaine fois, vous pourrez vous connecter avec {provider}.",
  linkOfferAccount: "Compte {provider} à associer :",
  linkOfferReported: "{account}, indiqué par {provider}",
  linkOfferReportedBy: "indiqué par {provider}",
  linkOfferNotYours: "Ce n'est pas votre compte {provider} ? Choisissez « Ne pas associer {provider} ».",
  linkOfferAnyWay: "Vous pouvez vous connecter comme vous le faites déjà : mot de passe, clé d'accès ou un autre fournisseur.",
  linkOfferNeverCreated: "Vous n'avez jamais créé de compte ici ? N'essayez pas de deviner un mot de passe. Contactez votre administrateur.",
  linkOfferDecline: "Ne pas associer {provider}",
  linkOfferSubmit: "Se connecter et associer {provider}",
  linkOfferLoadFailed: "Votre connexion auprès du fournisseur n'a pas pu être vérifiée. Réessayez ou continuez sans associer.",
  linkOfferRetry: "Réessayer",
  linkOfferContinueWithout: "Continuer sans associer",
  linkOfferExpired: "Cela a pris trop de temps. Connectez-vous de nouveau avec {provider}.",
  linkOfferLinked: "{provider} est maintenant associé à votre compte. Vous pouvez le retirer dans votre profil.",
  linkOfferNotLinked: "Vous êtes connecté, mais {provider} n'a pas été associé. Réessayez avec {provider} ou associez-le dans votre profil.",
  linkOfferContinue: "Continuer",
  linkOfferOtherAccount: "Vous êtes connecté en tant que {username}. Ce n'est pas le compte avec l'adresse {email}, {provider} n'a donc pas été associé.",
  linkOfferContinueAs: "Continuer en tant que {username}",
  linkOfferSwitch: "Se connecter à l'autre compte",
  linkOfferConfirmWith: "Confirmer avec {provider}",
  linkOfferConfirmStartFailed: "Impossible de lancer la confirmation avec {provider}.",
  linkOfferStorageBlocked: "Votre navigateur bloque le stockage de ce site, nécessaire pour terminer après la nouvelle connexion.",
  linkOfferConfirmFailed: "{provider} n'a pas pu confirmer votre connexion, rien n'a donc été associé.",
  linkOfferYourProvider: "votre fournisseur",
  linkOfferPasswordPrompt: "Confirmez avec votre mot de passe pour associer {provider} à votre compte.",
  linkOfferPasswordSubmit: "Associer {provider}",
  linkOfferFactorPrompt:
    "Confirmez avec votre second facteur pour associer {provider} à votre compte.",
  linkOfferFactorFailed: "Votre second facteur n'a pas pu être lu. Veuillez réessayer.",
  secondFactorCodeLabel: "Code de votre application d'authentification",
  secondFactorCodeHelp:
    "Chaque code ne sert qu'une fois. Si vous venez d'en utiliser un, attendez le suivant.",
  secondFactorOrKey:
    "Laissez le code vide pour utiliser votre clé d'accès ou votre clé de sécurité.",
  secondFactorKeyOnly: "Votre clé d'accès ou votre clé de sécurité vous sera demandée.",
  linkOfferUnreachable: "{provider} n’a pas pu être associé pour le moment. Réessayez ou continuez sans associer.",
  linkOfferOtherAccountUnnamed: "Vous êtes connecté en tant que {username}, qui n’est pas le compte auquel {provider} doit être associé.",
  linkOfferAnotherIdentity: "Vous vous êtes connecté à {provider} avec un autre compte que celui associé ici, rien n’a donc été associé. Réessayez avec le compte associé.",
  linkOfferSessionEnded: "Votre session a pris fin. Reconnectez-vous pour terminer l’association de {provider}.",
  linkOfferSignInAgain: "Se reconnecter",
  linkOfferManaged: "Vos fournisseurs de connexion sont gérés par votre organisation, rien n'a donc été associé. Un administrateur peut en retirer un ou vous inviter à en associer un autre.",
};

/**
 * German. Formal register (`Sie`), the convention for German product UI.
 * "Passkey" is kept as-is, which is what Apple and Google ship in German;
 * "Tenant" and "Slug" are kept and inflected as German nouns.
 */
const de: Bundle = {
  bootstrapNotice:
    "Administratorkonto erstellt. Melden Sie sich an, um fortzufahren.",
  loopBlocked:
    "Die Anwendung, bei der Sie sich anmelden, fordert Sie immer wieder zur erneuten Authentifizierung auf. Etwas ist falsch konfiguriert – bitte schließen Sie diese Seite und wenden Sie sich an die Administration dieser Anwendung.",
  reauthNotice: "Bitte melden Sie sich erneut an, um fortzufahren.",
  reauthNoticeMfa:
    "Die Anwendung, bei der Sie sich anmelden, erfordert eine Multi-Faktor-Authentifizierung. Bitte melden Sie sich erneut an und bestätigen Sie Ihren zweiten Faktor.",

  authenticationError:
    "Authentifizierungsfehler. Bitte melden Sie sich erneut an.",
  ssoStartFailed:
    "Die Anmeldung mit {provider} konnte nicht gestartet werden. Bitte versuchen Sie es erneut.",
  orgSlugRequired: "Bitte geben Sie den Slug Ihrer Organisation ein.",
  credentialsRequired: "Bitte geben Sie Benutzernamen und Passwort ein.",
  opaqueUnsupported:
    "Dieser Browser kann die vom Server verlangten OPAQUE-Einstellungen nicht verwenden, daher wurde Ihr Passwort nicht gesendet. Laden Sie die Seite neu oder wenden Sie sich an Ihre Administration.",
  opaqueRequired:
    "Diese Organisation erfordert die OPAQUE-Anmeldung, die dieser Browser nicht durchführen konnte. Bitte aktualisieren Sie Ihren Browser oder wenden Sie sich an Ihre Administration.",
  securityRejected:
    "Anfrage aus Sicherheitsgründen abgelehnt. Bitte laden Sie die Seite neu und versuchen Sie es erneut.",
  invalidCredentials:
    "Ungültige Anmeldedaten. Bitte versuchen Sie es erneut.",
  totpLengthRequired:
    "Bitte geben Sie den 6-stelligen Code aus Ihrer Authenticator-App ein.",
  invalidMfaCode: "MFA-Code ungültig oder abgelaufen.",

  webauthnCancelled:
    "Die Anfrage wurde abgebrochen oder ist abgelaufen. Sie können es erneut versuchen.",
  webauthnAlreadyRegistered:
    "Dieses Gerät ist bereits für Ihr Konto registriert. Versuchen Sie es mit einem anderen Gerät oder entfernen Sie zuerst das vorhandene.",
  webauthnTimeout:
    "Die Anfrage ist abgelaufen, bevor sie abgeschlossen wurde. Bitte versuchen Sie es erneut.",
  webauthnUnsupported:
    "Dieser Browser oder dieses Gerät kann nicht für Passkeys verwendet werden. Versuchen Sie einen anderen Browser oder eine andere Anmeldemethode.",
  webauthnUnknown:
    "Beim Einrichten dieses Geräts ist ein Fehler aufgetreten. Bitte versuchen Sie es erneut.",

  workspaceLegend: "Wählen Sie Ihren Arbeitsbereich",
  workspaceHelp:
    "Geben Sie Ihre Organisation ein, um fortzufahren. Fügen Sie einen Tenant nur hinzu, wenn Ihr Konto zu einem gehört.",
  orgSlugLabel: "Slug der Organisation",
  orgSlugPlaceholder: "meine-organisation",
  tenantSlugLabel: "Slug des Tenants",
  optionalSuffix: "(optional)",
  tenantSlugPlaceholder:
    "Leer lassen, um sich auf Organisationsebene anzumelden",
  tenantSlugHelp:
    "Konten auf Organisationsebene – einschließlich der bei der Einrichtung erstellten Administration – lassen dieses Feld leer. Tenant-Konten müssen ihren Tenant angeben.",
  continueAction: "Weiter",

  signInHeading: "Anmelden",
  workspaceSummaryLabel: "Arbeitsbereich:",
  organizationScopeSuffix: "(Organisation)",
  usernameLabel: "Benutzername oder E-Mail",
  usernamePlaceholder: "Benutzername oder E-Mail",
  passwordLabel: "Passwort",
  forgotPassword: "Passwort vergessen?",
  backAction: "Zurück",
  signInAction: "Anmelden",
  cancelAuthorizationAction: "Abbrechen",
  signingIn: "Anmeldung läuft...",
  orSeparator: "oder",
  ssoRedirecting: "Weiterleitung zu {provider} …",
  ssoChooseAnother: "Anders anmelden",
  passkeySignIn: "Mit einem Passkey anmelden",
  waitingForDevice: "Warten auf Ihr Gerät…",

  mfaHeading: "Zwei-Faktor-Authentifizierung",
  mfaPrompt:
    "Geben Sie den 6-stelligen Code aus Ihrer Authenticator-App ein.",
  mfaCodeLabel: "Authentifizierungscode",
  mfaPasskeyAction:
    "Stattdessen einen Passkey oder Sicherheitsschlüssel verwenden",
  verifyAction: "Bestätigen",
  verifying: "Wird überprüft...",
  consentCrumb: "Ihre Daten freigeben",
  consentClientCrumb: "Anwendung zulassen",
  consentHeading: "Ihre Daten freigeben?",
  consentIntro:
    "{client} möchte einige Ihrer Daten einsehen. Ohne Ihre Zustimmung wird nichts weitergegeben.",
  consentPhone: "Ihre Telefonnummer",
  consentAddress: "Ihre Postanschrift",
  consentClientHeading: "Darf diese Anwendung für Sie handeln?",
  consentClientIntro:
    "Eine Anwendung möchte auf Ihr Konto zugreifen. Ohne Ihre Zustimmung erhält sie keinen Zugriff. Sie nennt sich:",
  consentClientUnverified:
    "Diese Anwendung hat sich selbst registriert. Ihr Administrator hat sie nicht geprüft.",
  consentAppName: "Name der Anwendung",
  consentNameUnchecked: "Niemand hat diesen Namen geprüft. Prüfen Sie die Adresse, zu der Sie zurückkehren.",
  consentAppId: "Kennung",
  consentReturnsTo: "Nach Ihrer Antwort kehren Sie zurück zu",
  consentReturnsToOneOf: "Nach Ihrer Antwort kehren Sie zu einer dieser Adressen zurück",
  consentResource: "Sie verlangt Zugriff auf diesen Dienst",
  consentNameUnavailable: "Der Name dieser Anwendung konnte nicht geladen werden. Behandeln Sie sie als ungeprüft.",
  consentClientReach:
    "Mit Ihrer Zustimmung kann sie auch diesen Anmeldedienst in Ihrem Namen nutzen, mit den Berechtigungen, die Sie hier haben. Die folgende Liste schränkt das nicht ein.",
  consentClientScopes: "Sie fordert an:",
  consentClientNoScopes:
    "Sie fordert keine bestimmte Berechtigung an, nur für Sie zu handeln.",
  consentClientWithdrawNote:
    "Sie können die Zustimmung später unter Datenschutz und Daten widerrufen. Die Anwendung verliert dann ihren Zugriff und muss Sie erneut fragen; ein Zugriffstoken, das sie bereits besitzt, gilt bis zu seinem Ablauf.",
  consentScopeOpenid: "Sie zu erkennen und anzumelden",
  consentScopeProfile: "Ihren Namen und Benutzernamen",
  consentScopeEmail: "Ihre E-Mail-Adresse",
  consentScopeRoles: "Ihre Rollen in diesem System",
  consentScopeOther: "Die Berechtigung „{scope}“",
  consentWithdrawNote:
    "Sie können diese Zustimmung jederzeit unter Datenschutz und Daten widerrufen; sie wirkt sofort.",
  consentAllowAction: "Zulassen",
  consentDenyAction: "Jetzt nicht",
  consentSaving: "Wird gespeichert...",
  consentFailed: "Ihre Antwort konnte nicht gespeichert werden. Bitte versuchen Sie es erneut.",
  consentNothingToDo: "Hier gibt es nichts zu entscheiden. Sie können diese Seite schließen.",

  // ─── Linking at sign-in ─────────────────────────────────────────────────
  linkOfferLoading: "Ihre Anmeldung wird geprüft …",
  linkOfferHeading: "Sie haben bereits ein Konto",
  linkOfferIntro: "Hier gibt es ein Konto mit der Adresse {email}. Melden Sie sich einmal dort an, dann wird {provider} damit verknüpft. Beim nächsten Mal können Sie sich mit {provider} anmelden.",
  linkOfferAccount: "Zu verknüpfendes {provider}-Konto:",
  linkOfferReported: "{account}, laut {provider}",
  linkOfferReportedBy: "laut {provider}",
  linkOfferNotYours: "Ist das nicht Ihr {provider}-Konto? Wählen Sie „{provider} nicht verknüpfen“.",
  linkOfferAnyWay: "Sie können sich so anmelden, wie Sie es bereits tun: mit Passwort, Passkey oder einem anderen Anbieter.",
  linkOfferNeverCreated: "Sie haben hier nie ein Konto angelegt? Raten Sie kein Passwort. Wenden Sie sich an Ihre Administration.",
  linkOfferDecline: "{provider} nicht verknüpfen",
  linkOfferSubmit: "Anmelden und {provider} verknüpfen",
  linkOfferLoadFailed: "Ihre Anmeldung beim Anbieter konnte nicht geprüft werden. Versuchen Sie es erneut oder fahren Sie ohne Verknüpfung fort.",
  linkOfferRetry: "Erneut versuchen",
  linkOfferContinueWithout: "Ohne Verknüpfung fortfahren",
  linkOfferExpired: "Das hat zu lange gedauert. Melden Sie sich erneut mit {provider} an.",
  linkOfferLinked: "{provider} ist jetzt mit Ihrem Konto verknüpft. Sie können die Verknüpfung in Ihrem Profil entfernen.",
  linkOfferNotLinked: "Sie sind angemeldet, aber {provider} wurde nicht verknüpft. Versuchen Sie es erneut mit {provider} oder verknüpfen Sie es in Ihrem Profil.",
  linkOfferContinue: "Weiter",
  linkOfferOtherAccount: "Sie haben sich als {username} angemeldet. Das ist nicht das Konto mit der Adresse {email}, daher wurde {provider} nicht verknüpft.",
  linkOfferContinueAs: "Als {username} fortfahren",
  linkOfferSwitch: "Beim anderen Konto anmelden",
  linkOfferConfirmWith: "Mit {provider} bestätigen",
  linkOfferConfirmStartFailed: "Die Bestätigung mit {provider} konnte nicht gestartet werden.",
  linkOfferStorageBlocked: "Ihr Browser blockiert den Speicher dieser Website, der zum Abschließen nach der erneuten Anmeldung nötig ist.",
  linkOfferConfirmFailed: "{provider} konnte Ihre Anmeldung nicht bestätigen, daher wurde nichts verknüpft.",
  linkOfferYourProvider: "Ihrem Anbieter",
  linkOfferPasswordPrompt: "Bestätigen Sie mit Ihrem Passwort, um {provider} mit Ihrem Konto zu verknüpfen.",
  linkOfferPasswordSubmit: "{provider} verknüpfen",
  linkOfferFactorPrompt:
    "Bestätigen Sie mit Ihrem zweiten Faktor, um {provider} mit Ihrem Konto zu verknüpfen.",
  linkOfferFactorFailed:
    "Ihr zweiter Faktor konnte nicht gelesen werden. Bitte versuchen Sie es erneut.",
  secondFactorCodeLabel: "Code aus Ihrer Authentifizierungs-App",
  secondFactorCodeHelp:
    "Jeder Code gilt nur einmal. Haben Sie gerade einen verwendet, warten Sie auf den nächsten.",
  secondFactorOrKey:
    "Lassen Sie den Code leer, um Ihren Passkey oder Sicherheitsschlüssel zu verwenden.",
  secondFactorKeyOnly: "Sie werden nach Ihrem Passkey oder Sicherheitsschlüssel gefragt.",
  linkOfferUnreachable: "{provider} konnte gerade nicht verknüpft werden. Versuchen Sie es erneut oder fahren Sie ohne Verknüpfung fort.",
  linkOfferOtherAccountUnnamed: "Sie sind als {username} angemeldet. Das ist nicht das Konto, mit dem {provider} verknüpft werden soll.",
  linkOfferAnotherIdentity: "Sie haben sich bei {provider} mit einem anderen Konto als dem hier verknüpften angemeldet, daher wurde nichts verknüpft. Versuchen Sie es mit dem verknüpften Konto erneut.",
  linkOfferSessionEnded: "Ihre Sitzung ist beendet. Melden Sie sich erneut an, um die Verknüpfung mit {provider} abzuschließen.",
  linkOfferSignInAgain: "Erneut anmelden",
  linkOfferManaged: "Ihre Anmeldeanbieter werden von Ihrer Organisation verwaltet, daher wurde nichts verknüpft. Ein Administrator kann einen entfernen oder Sie einladen, einen weiteren zu verknüpfen.",
};

/**
 * Spanish. Informal register (`tú`), the convention for Spanish product UI.
 * "Passkey" is rendered *clave de acceso*, which is what Apple and Google ship
 * in Spanish; "tenant" and "slug" are kept.
 */
const es: Bundle = {
  bootstrapNotice:
    "Cuenta de administrador creada. Inicia sesión para continuar.",
  loopBlocked:
    "La aplicación en la que estás iniciando sesión te pide autenticarte una y otra vez. Hay algo mal configurado: cierra esta página y ponte en contacto con el administrador de esa aplicación.",
  reauthNotice: "Vuelve a iniciar sesión para continuar.",
  reauthNoticeMfa:
    "La aplicación en la que estás iniciando sesión requiere autenticación multifactor. Vuelve a iniciar sesión y completa tu segundo factor.",

  authenticationError: "Error de autenticación. Vuelve a iniciar sesión.",
  ssoStartFailed:
    "No se pudo iniciar la sesión con {provider}. Inténtalo de nuevo.",
  orgSlugRequired: "Introduce el slug de tu organización.",
  credentialsRequired: "Introduce tu nombre de usuario y tu contraseña.",
  opaqueUnsupported:
    "Este navegador no puede usar los ajustes OPAQUE que pide el servidor, por lo que no se ha enviado tu contraseña. Recarga la página o ponte en contacto con tu administrador.",
  opaqueRequired:
    "Esta organización requiere el inicio de sesión OPAQUE, que este navegador no ha podido completar. Actualiza el navegador o ponte en contacto con tu administrador.",
  securityRejected:
    "Solicitud rechazada por motivos de seguridad. Recarga la página e inténtalo de nuevo.",
  invalidCredentials: "Credenciales no válidas. Inténtalo de nuevo.",
  totpLengthRequired:
    "Introduce el código de 6 dígitos de tu aplicación de autenticación.",
  invalidMfaCode: "Código MFA no válido o caducado.",

  webauthnCancelled:
    "La solicitud se canceló o caducó. Puedes intentarlo de nuevo.",
  webauthnAlreadyRegistered:
    "Este dispositivo ya está registrado en tu cuenta. Prueba con otro dispositivo o elimina primero el existente.",
  webauthnTimeout:
    "La solicitud caducó antes de completarse. Inténtalo de nuevo.",
  webauthnUnsupported:
    "Este navegador o dispositivo no se puede usar con claves de acceso. Prueba con otro navegador o usa otro método de inicio de sesión.",
  webauthnUnknown:
    "Se ha producido un problema al configurar este dispositivo. Inténtalo de nuevo.",

  workspaceLegend: "Selecciona tu espacio de trabajo",
  workspaceHelp:
    "Introduce tu organización para continuar. Añade un tenant solo si tu cuenta pertenece a uno.",
  orgSlugLabel: "Slug de la organización",
  orgSlugPlaceholder: "mi-organizacion",
  tenantSlugLabel: "Slug del tenant",
  optionalSuffix: "(opcional)",
  tenantSlugPlaceholder:
    "Déjalo en blanco para iniciar sesión a nivel de organización",
  tenantSlugHelp:
    "Las cuentas de nivel de organización —incluida la del administrador creado durante la instalación— dejan este campo en blanco. Las cuentas de tenant deben indicar su tenant.",
  continueAction: "Continuar",

  signInHeading: "Iniciar sesión",
  workspaceSummaryLabel: "Espacio de trabajo:",
  organizationScopeSuffix: "(organización)",
  usernameLabel: "Nombre de usuario o correo electrónico",
  usernamePlaceholder: "nombre de usuario o correo electrónico",
  passwordLabel: "Contraseña",
  forgotPassword: "¿Has olvidado tu contraseña?",
  backAction: "Atrás",
  signInAction: "Iniciar sesión",
  cancelAuthorizationAction: "Cancelar",
  signingIn: "Iniciando sesión...",
  orSeparator: "o",
  ssoRedirecting: "Redirigiendo a {provider}…",
  ssoChooseAnother: "Elegir otra forma de iniciar sesión",
  passkeySignIn: "Iniciar sesión con una clave de acceso",
  waitingForDevice: "Esperando a tu dispositivo…",

  mfaHeading: "Autenticación de dos factores",
  mfaPrompt: "Introduce el código de 6 dígitos de tu aplicación de autenticación.",
  mfaCodeLabel: "Código de autenticación",
  mfaPasskeyAction: "Usa una clave de acceso o una llave de seguridad",
  verifyAction: "Verificar",
  verifying: "Verificando...",
  consentCrumb: "Compartir tus datos",
  consentClientCrumb: "Autorizar una aplicación",
  consentHeading: "¿Compartir tus datos?",
  consentIntro:
    "{client} solicita ver algunos de tus datos. No se comparte nada si no lo autorizas.",
  consentPhone: "Tu número de teléfono",
  consentAddress: "Tu dirección postal",
  consentClientHeading: "¿Permitir que esta aplicación actúe por ti?",
  consentClientIntro:
    "Una aplicación solicita acceso a tu cuenta. Solo lo obtiene si lo autorizas. Se identifica así:",
  consentClientUnverified:
    "Esta aplicación se registró a sí misma. Tu administrador no la ha verificado.",
  consentAppName: "Nombre de la aplicación",
  consentNameUnchecked: "Nadie ha comprobado este nombre. Comprueba la dirección a la que vuelves.",
  consentAppId: "Identificador",
  consentReturnsTo: "Después de responder, vuelves a",
  consentReturnsToOneOf: "Después de responder, vuelves a una de estas direcciones",
  consentResource: "Pide acceso a este servicio",
  consentNameUnavailable: "No se pudo cargar el nombre de esta aplicación. Trátala como no verificada.",
  consentClientReach:
    "Si lo autorizas, también podrá usar este servicio de inicio de sesión en tu nombre, con los permisos que tienes aquí. La lista siguiente no limita ese acceso.",
  consentClientScopes: "Solicita:",
  consentClientNoScopes:
    "No solicita ningún permiso concreto, solo actuar por ti.",
  consentClientWithdrawNote:
    "Puedes retirar esta autorización más adelante desde Privacidad y datos. La aplicación perderá entonces el acceso y tendrá que volver a pedírtela; un token de acceso que ya tenga sigue siendo válido hasta que caduque.",
  consentScopeOpenid: "Reconocerte e iniciar tu sesión",
  consentScopeProfile: "Tu nombre y tu nombre de usuario",
  consentScopeEmail: "Tu dirección de correo electrónico",
  consentScopeRoles: "Los roles que tienes aquí",
  consentScopeOther: "El permiso «{scope}»",
  consentWithdrawNote:
    "Puedes retirar esta autorización en cualquier momento desde Privacidad y datos, con efecto inmediato.",
  consentAllowAction: "Permitir",
  consentDenyAction: "Ahora no",
  consentSaving: "Guardando...",
  consentFailed: "No se ha podido registrar tu respuesta. Inténtalo de nuevo.",
  consentNothingToDo: "Aquí no hay nada que decidir. Puedes cerrar esta página.",

  // ─── Linking at sign-in ─────────────────────────────────────────────────
  linkOfferLoading: "Comprobando su inicio de sesión…",
  linkOfferHeading: "Ya tiene una cuenta",
  linkOfferIntro: "Aquí existe una cuenta con la dirección {email}. Inicie sesión en ella una vez y {provider} quedará vinculado. La próxima vez podrá iniciar sesión con {provider}.",
  linkOfferAccount: "Cuenta de {provider} que se vinculará:",
  linkOfferReported: "{account}, según {provider}",
  linkOfferReportedBy: "según {provider}",
  linkOfferNotYours: "¿No es su cuenta de {provider}? Elija \"No vincular {provider}\".",
  linkOfferAnyWay: "Puede iniciar sesión como ya lo hace: con contraseña, llave de acceso u otro proveedor.",
  linkOfferNeverCreated: "¿Nunca creó una cuenta aquí? No intente adivinar una contraseña. Consulte a su administrador.",
  linkOfferDecline: "No vincular {provider}",
  linkOfferSubmit: "Iniciar sesión y vincular {provider}",
  linkOfferLoadFailed: "No se pudo comprobar su inicio de sesión con el proveedor. Inténtelo de nuevo o continúe sin vincular.",
  linkOfferRetry: "Reintentar",
  linkOfferContinueWithout: "Continuar sin vincular",
  linkOfferExpired: "Ha tardado demasiado. Vuelva a iniciar sesión con {provider}.",
  linkOfferLinked: "{provider} ya está vinculado a su cuenta. Puede quitarlo en su perfil.",
  linkOfferNotLinked: "Ha iniciado sesión, pero {provider} no se vinculó. Vuelva a intentarlo con {provider} o vincúlelo en su perfil.",
  linkOfferContinue: "Continuar",
  linkOfferOtherAccount: "Ha iniciado sesión como {username}. No es la cuenta con la dirección {email}, así que {provider} no se vinculó.",
  linkOfferContinueAs: "Continuar como {username}",
  linkOfferSwitch: "Iniciar sesión en la otra cuenta",
  linkOfferConfirmWith: "Confirmar con {provider}",
  linkOfferConfirmStartFailed: "No se pudo iniciar la confirmación con {provider}.",
  linkOfferStorageBlocked: "Su navegador bloquea el almacenamiento de este sitio, necesario para terminar después de volver a iniciar sesión.",
  linkOfferConfirmFailed: "{provider} no pudo confirmar su inicio de sesión, así que no se vinculó nada.",
  linkOfferYourProvider: "su proveedor",
  linkOfferPasswordPrompt: "Confirme con su contraseña para vincular {provider} a su cuenta.",
  linkOfferPasswordSubmit: "Vincular {provider}",
  linkOfferFactorPrompt: "Confirme con su segundo factor para vincular {provider} a su cuenta.",
  linkOfferFactorFailed: "No se pudo leer su segundo factor. Inténtelo de nuevo.",
  secondFactorCodeLabel: "Código de su aplicación de autenticación",
  secondFactorCodeHelp:
    "Cada código sirve una sola vez. Si acaba de usar uno, espere al siguiente.",
  secondFactorOrKey: "Deje el código vacío para usar su clave de acceso o llave de seguridad.",
  secondFactorKeyOnly: "Se le pedirá su clave de acceso o llave de seguridad.",
  linkOfferUnreachable: "No se ha podido vincular {provider} en este momento. Inténtelo de nuevo o continúe sin vincular.",
  linkOfferOtherAccountUnnamed: "Ha iniciado sesión como {username}, que no es la cuenta a la que se va a vincular {provider}.",
  linkOfferAnotherIdentity: "Ha iniciado sesión en {provider} con una cuenta distinta de la vinculada aquí, así que no se vinculó nada. Inténtelo de nuevo con la cuenta vinculada.",
  linkOfferSessionEnded: "Su sesión ha finalizado. Vuelva a iniciar sesión para terminar de vincular {provider}.",
  linkOfferSignInAgain: "Iniciar sesión de nuevo",
  linkOfferManaged: "Su organización gestiona sus proveedores de acceso, por lo que no se ha vinculado nada. Un administrador puede quitar uno o invitarle a vincular otro.",
};

/**
 * Every bundle, keyed by locale.
 *
 * `Record<Locale, Bundle>` rather than a looser map: adding a sixth locale to
 * {@link LOCALES} without a bundle here does not compile, which is the half of
 * `scripts/check-locale-bundle-sync.py`'s job that TypeScript can do on its
 * own. The script covers the half it cannot — agreement with the Rust enum.
 */
export const MESSAGES: Record<Locale, Bundle> = { en, it, fr, de, es };

/**
 * Substitute `{name}` placeholders.
 *
 * The one interpolated message is {@link en.ssoStartFailed}, which names a
 * federation provider. Deliberately tiny and deliberately not a template
 * engine: it replaces named placeholders with plain strings and does no
 * escaping of its own, because the result is rendered by React as a text node
 * and React escapes it.
 *
 * A placeholder with no value is left as it is rather than replaced with
 * `undefined` — a message reading `{provider}` is a visible bug report, and
 * one reading `undefined` is a puzzle.
 */
export function format(
  template: string,
  values: Readonly<Record<string, string>>,
): string {
  return template.replace(/\{(\w+)\}/g, (whole, name: string) =>
    Object.prototype.hasOwnProperty.call(values, name) ? values[name] : whole,
  );
}

/**
 * The bundle for `locale`.
 *
 * Total by type: `locale` is a {@link Locale}, so there is always a bundle,
 * and the argument that could be `undefined` was resolved to
 * {@link DEFAULT_LOCALE} by whoever read it out of the URL.
 */
export function messagesFor(locale: Locale): Bundle {
  return MESSAGES[locale];
}

/** The locales that have a bundle. Equals {@link LOCALES}; asserted by a test. */
export const TRANSLATED_LOCALES = Object.keys(MESSAGES) as Locale[];

export { DEFAULT_LOCALE, LOCALES, type Locale };
