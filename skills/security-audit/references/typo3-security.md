<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
<!-- SPDX-FileCopyrightText: Lufox Digital GmbH -->

# TYPO3 Security Patterns (PHP-level)

Security patterns specific to TYPO3 CMS — PHP-level patterns only. For Fluid template auto-escape / ViewHelper pitfalls see `typo3-fluid-security.md`; for TypoScript / TSconfig see `typo3-typoscript-security.md`.

## QueryBuilder: createNamedParameter() for SQL Safety

TYPO3's QueryBuilder provides SQL injection protection through named parameters.

```php
<?php
declare(strict_types=1);

use TYPO3\CMS\Core\Database\ConnectionPool;
use TYPO3\CMS\Core\Database\Connection;
use TYPO3\CMS\Core\Database\Query\QueryBuilder;

// VULNERABLE: String concatenation in QueryBuilder
final class UserRepositoryUnsafe
{
    public function __construct(
        private readonly ConnectionPool $connectionPool,
    ) {}

    public function findByUsername(string $username): array
    {
        $queryBuilder = $this->connectionPool
            ->getQueryBuilderForTable('fe_users');

        // DO NOT concatenate user input into queries
        return $queryBuilder
            ->select('*')
            ->from('fe_users')
            ->where('username = ' . $queryBuilder->quote($username))  // quote() is NOT sufficient
            ->executeQuery()
            ->fetchAllAssociative();
    }
}

// SECURE: Use createNamedParameter()
final class UserRepositorySafe
{
    public function __construct(
        private readonly ConnectionPool $connectionPool,
    ) {}

    public function findByUsername(string $username): array
    {
        $queryBuilder = $this->connectionPool
            ->getQueryBuilderForTable('fe_users');

        return $queryBuilder
            ->select('*')
            ->from('fe_users')
            ->where(
                $queryBuilder->expr()->eq(
                    'username',
                    $queryBuilder->createNamedParameter($username)
                )
            )
            ->executeQuery()
            ->fetchAllAssociative();
    }

    public function findByIds(array $ids): array
    {
        $queryBuilder = $this->connectionPool
            ->getQueryBuilderForTable('fe_users');

        return $queryBuilder
            ->select('*')
            ->from('fe_users')
            ->where(
                $queryBuilder->expr()->in(
                    'uid',
                    $queryBuilder->createNamedParameter(
                        $ids,
                        Connection::PARAM_INT_ARRAY  // Type hint for integer arrays
                    )
                )
            )
            ->executeQuery()
            ->fetchAllAssociative();
    }

    /**
     * For LIKE queries, use createNamedParameter with explicit escaping.
     */
    public function searchByName(string $searchTerm): array
    {
        $queryBuilder = $this->connectionPool
            ->getQueryBuilderForTable('fe_users');

        return $queryBuilder
            ->select('*')
            ->from('fe_users')
            ->where(
                $queryBuilder->expr()->like(
                    'username',
                    $queryBuilder->createNamedParameter(
                        '%' . $queryBuilder->escapeLikeWildcards($searchTerm) . '%'
                    )
                )
            )
            ->executeQuery()
            ->fetchAllAssociative();
    }
}
```

### An SQL expression on the left: `comparison()`, not `eq()`

A raw query is often concatenated because the left side is an expression rather than a column — `REPLACE(ext_key, '_', '') = …`, `LOWER(email) = …` — and `expr()->eq()` seems unable to take one. It cannot: TYPO3's `ExpressionBuilder::eq(string $fieldName, $value)` passes `$fieldName` through `quoteIdentifier()` (v13.4 `ExpressionBuilder.php:86`), so the whole expression becomes one backtick-quoted column name. `expr()->comparison()` concatenates both sides unchanged; build the left side from `quoteIdentifier()` for columns and `quote()` for constant literals, and keep the user value in `createNamedParameter()`:

```php
$queryBuilder->expr()->comparison(
    'REPLACE(' . $queryBuilder->quoteIdentifier('ext_key') . ', '
        . $queryBuilder->quote('_') . ', ' . $queryBuilder->quote('') . ')',
    '=',
    $queryBuilder->createNamedParameter(str_replace('_', '', $key))
)
```

`quote()` on a constant literal like `'_'` is correct; the `->quote\(` detection pattern below targets user input. Do not write those literals as `"_"`: double quotes are a string only in MySQL without `ANSI_QUOTES`, and an identifier under `ANSI_QUOTES` (MySQL/MariaDB: `Unknown column '_' in 'WHERE'`) and in PostgreSQL (`column "_" does not exist`).

### Never count a SELECT with `executeStatement()`

`Connection::executeStatement()` returns the driver's affected-row count, meant for `INSERT`/`UPDATE`/`DELETE`. For a `SELECT` only `mysqli` happens to fill it with the row count. Measured with doctrine/dbal 4.4 on MariaDB 10.11 and SQLite: `pdo_mysql` returns `0` even when rows match and leaves the result set unread, so the next query on the shared connection fails with `SQLSTATE[HY000]: General error: 2014`; `pdo_sqlite` returns the change count of the last write on the connection, so the answer depends on that write, not on the query. Code like `if ($connection->executeStatement('SELECT …') > 0)` is therefore a correctness defect on every driver but `mysqli` — and in practice it travels with string-concatenated SQL. Count with `$queryBuilder->count('uid')->…->executeQuery()->fetchOne()` instead.

## FormProtection (CSRF Prevention)

TYPO3 uses form protection tokens (CSRF tokens) for backend modules and install tool.

```php
<?php
declare(strict_types=1);

use TYPO3\CMS\Core\FormProtection\FormProtectionFactory;
use TYPO3\CMS\Extbase\Mvc\Controller\ActionController;

// SECURE: Generate and validate CSRF tokens in a backend Extbase module
final class BackendModuleController extends ActionController
{
    public function __construct(
        private readonly FormProtectionFactory $formProtectionFactory,
    ) {}

    public function formAction(int $recordUid): ResponseInterface
    {
        // TYPO3 v13: ExtbaseRequestInterface implements ServerRequestInterface,
        // so $this->request can be passed straight to createFromRequest().
        //
        // TYPO3 v12 (LTS): ExtbaseRequestInterface does NOT implement
        // ServerRequestInterface directly — unwrap the underlying request
        // explicitly. The helper below works on both and is safe to copy
        // verbatim when your extension supports the v12/v13 overlap window.
        $psrRequest = method_exists($this->request, 'getRequest')
            ? $this->request->getRequest()   // v12 Extbase\Request wraps the PSR-7
            : $this->request;                // v13+ already-is PSR-7
        $formProtection = $this->formProtectionFactory->createFromRequest($psrRequest);

        // Generate token for a specific form/action combination
        $token = $formProtection->generateToken(
            'myExtension',       // Form identifier
            'deleteRecord',      // Action
            (string) $recordUid  // Optional: specific record
        );

        // Pass token to Fluid template
        $this->view->assign('csrfToken', $token);

        return $this->htmlResponse();
    }

    public function deleteAction(int $recordUid): ResponseInterface
    {
        $psrRequest = method_exists($this->request, 'getRequest')
            ? $this->request->getRequest()
            : $this->request;
        $formProtection = $this->formProtectionFactory->createFromRequest($psrRequest);
        $token = (string)($psrRequest->getParsedBody()['csrfToken'] ?? '');

        // Validate token before processing
        if (!$formProtection->validateToken(
            $token,
            'myExtension',
            'deleteRecord',
            (string) $recordUid
        )) {
            throw new \RuntimeException('CSRF token validation failed');
        }

        // Safe to proceed with deletion
        $this->repository->remove($recordUid);
        $formProtection->clean();

        return $this->redirect('list');
    }
}
```

## Trusted Properties (HMAC-Signed Form Field Lists)

```php
<?php
declare(strict_types=1);

// TYPO3 Extbase trusted properties protect against mass assignment.
// The form generates an HMAC-signed list of allowed properties as a hidden field.

// In Fluid template:
// <f:form action="update" object="{user}" name="user">
//   <f:form.textfield property="firstName" />
//   <f:form.textfield property="lastName" />
//   <f:form.textfield property="email" />
//   <!-- __trustedProperties auto-generated: HMAC(['firstName','lastName','email']) -->
// </f:form>

// The following patterns WEAKEN trusted properties protection:

// VULNERABLE: Allowing all properties bypasses HMAC protection
use TYPO3\CMS\Extbase\Mvc\Controller\ActionController;

final class UserControllerUnsafe extends ActionController
{
    public function initializeUpdateAction(): void
    {
        // DO NOT allow all properties
        $this->arguments['user']
            ->getPropertyMappingConfiguration()
            ->allowAllProperties();  // Bypasses trusted properties entirely
    }
}

// VULNERABLE: Setting creation/modification allowed without restriction
// $this->arguments['user']
//     ->getPropertyMappingConfiguration()
//     ->setTypeConverterOption(
//         PersistentObjectConverter::class,
//         PersistentObjectConverter::CONFIGURATION_CREATION_ALLOWED,
//         true
//     );

// SECURE: Only allow explicitly needed properties
final class UserControllerSafe extends ActionController
{
    public function initializeUpdateAction(): void
    {
        $config = $this->arguments['user']->getPropertyMappingConfiguration();

        // Only allow the specific properties the form should set
        $config->allowProperties('firstName', 'lastName', 'email');

        // Explicitly skip sensitive properties
        $config->skipProperties('admin', 'usergroup', 'disable', 'deleted');
    }

    public function updateAction(\MyVendor\MyExt\Domain\Model\User $user): void
    {
        $this->userRepository->update($user);
        $this->redirect('list');
    }
}
```

## FAL (File Abstraction Layer) for Safe File Handling

```php
<?php
declare(strict_types=1);

use TYPO3\CMS\Core\Resource\ResourceFactory;
use TYPO3\CMS\Core\Resource\Security\FileNameValidator;

// VULNERABLE: Direct file operations bypass FAL security
// move_uploaded_file($_FILES['file']['tmp_name'], 'fileadmin/' . $_FILES['file']['name']);

// SECURE: Use FAL for all file operations
final class FileUploadService
{
    public function __construct(
        private readonly ResourceFactory $resourceFactory,
        private readonly FileNameValidator $fileNameValidator,
    ) {}

    public function handleUpload(array $uploadedFile, string $targetFolder): void
    {
        $fileName = $uploadedFile['name'];

        // FAL validates file extensions against deny patterns
        if (!$this->fileNameValidator->isValid($fileName)) {
            throw new \RuntimeException('File type not allowed: ' . $fileName);
        }

        // Use FAL storage for upload (applies all configured security checks)
        $storage = $this->resourceFactory->getDefaultStorage();
        $folder = $storage->getFolder($targetFolder);

        $storage->addFile(
            $uploadedFile['tmp_name'],
            $folder,
            $fileName,
        );
    }
}

// FAL's default deny pattern (FILE_DENY_PATTERN_DEFAULT):
//   \.(php[3-8]?|phpsh|phtml|pht|phar|shtml|cgi)(\..*)?$|^\.htaccess$
// Blocks: php, php3-php8, phpsh, phtml, pht, phar, shtml, cgi, .htaccess
// NOT blocked by default: pl, asp, aspx, js, jsp, py, rb, sh, exe, ...
// Tighten $GLOBALS['TYPO3_CONF_VARS']['BE']['fileDenyPattern'] if the host
// stack serves any of these via an interpreter (IIS .asp/.aspx, Perl .pl,
// or a misconfigured web server handling .js as a script).
```

### An image that leaves the installation keeps its metadata

An extension that sends an image to another system (a model provider, a
translation service, a feed) sends what the camera wrote into the file too:
the GPS position, the time, the device and a preview. A call of the image
processing does not remove that by itself. Read in TYPO3 13.4.42 and 14.3.9:

- `$file->process(ProcessedFile::CONTEXT_IMAGECROPSCALEMASK, …)` returns the
  **original** when neither the size nor the format changes, and also when no
  image processor is installed or the processor fails. There is no error:
  `$processedFile->usesOriginalFile()` is true, and the bytes are the unchanged
  upload. Read them with `$file->getContents()`, because the processed file
  cannot read them when the processing folder is on another storage.
- In a backend request TYPO3 only queues the processing: `usesOriginalFile()`
  is false and `getContents()` is empty. Set the context aspect
  `fileProcessing` to `new FileProcessingAspect(false)` before the call and
  restore it afterwards.
- A value in `additionalParameters`, for example `-strip`, makes TYPO3 create
  a new file, unless the processor is off or fails. `-strip` is not enough:
  GraphicsMagick keeps the text parts of a PNG, and a PNG that ImageMagick made
  from a photo holds the GPS position there.
- The new file stays in the public folder for processed files
  (`fileadmin/_processed_/`), with a row in `sys_file_processedfile`. A web server
  rule that blocks the folder of the original does not cover it. `process()` can
  write nowhere else, and `GraphicalFunctions::resize()` writes to the public
  `typo3temp/assets/images/`. For a copy that only leaves the installation, let a
  subclass of `GraphicalFunctions` override `imageMagickExec()` and write to a
  file from `GeneralUtility::tempnam()`, which lies in `var/transient`. Delete that
  file after reading, in a `finally` block. Set `addFrameSelection` to true there:
  with `GFX/processor_allowFrameSelection` switched off, ImageMagick writes a file
  for each frame of an animation, with names of its own. Refuse a path with `*`,
  `?`, `[ ]`, `{ }` or `%`: the program can read it as a pattern and take a
  neighbour, for example `photo1.jpg` for `photo?.jpg` and `photo0.jpg` for
  `photo%d.jpg`.

So check the bytes that leave, behind the processing and whoever produced
them. Keep the parts that draw the image instead of removing the kinds of
metadata you know. A PNG needs `IHDR`, `PLTE`, `tRNS`, `IDAT` and `IEND`:

```php
// For PNG only: request it with 'fileExtension' => 'png' in the processing.
// Copies the parts that draw the image. Null: this is no complete PNG, so do not send it.
function pngWithoutMetadata(string $png): ?string
{
    if (!str_starts_with($png, "\x89PNG\r\n\x1a\n")) {
        return null;
    }
    $fixedLength = ['IHDR' => 13, 'IEND' => 0]; // more bytes in them draw nothing
    $copy = substr($png, 0, 8);
    $hasPixels = false;
    for ($at = 8; $at + 12 <= strlen($png); $at += 12 + $length) {
        $length = unpack('N', $png, $at)[1];
        $type = substr($png, $at + 4, 4);
        if ($at + 12 + $length > strlen($png)
            || ($at === 8) !== ($type === 'IHDR')
            || $length !== ($fixedLength[$type] ?? $length)
        ) {
            return null;
        }
        if (in_array($type, ['IHDR', 'PLTE', 'tRNS', 'IDAT', 'IEND'], true)) {
            $copy .= substr($png, $at, 12 + $length);
        }
        $hasPixels = $hasPixels || ($type === 'IDAT' && $length > 0);
        if ($type === 'IEND') {
            return $hasPixels ? $copy : null; // whatever stands behind the end is left out
        }
    }

    return null;
}
```

The colour profile goes too, because it can hold descriptions of its own. A photo
with another profile than sRGB then looks slightly different. When the colours
matter, convert it to sRGB before the TYPO3 processing: with the default settings
the processing removes the profile without converting.

A JPEG needs the same, with other parts:

- its frame (`SOF`), its tables (`DQT`, `DHT`, `DAC`), the restart interval
  (`DRI`) and its scans. Without `DRI` the picture is broken.
- the first 14 bytes of the `APP14` segment of Adobe (length field included).
  They say how the colours are stored, and without them a CMYK photo changes
  its colours.
- nothing behind the first `EOI` after the scans. A second image with its own
  metadata can stand there.

What to check in a review:

- [ ] The test sends a photo that **holds** a GPS position and reads the bytes
      that arrive at the other side. A generated test image has no metadata, so
      it passes with every implementation.
- [ ] The photo in that test already has the right size and the format that the
      code requests: with `'fileExtension' => 'png'` a PNG that holds a GPS
      position. With the default settings of TYPO3, a photo that is scaled and
      stays a JPEG loses its Exif data anyway, so it passes without any
      protection. Scaled to PNG by ImageMagick, it keeps the GPS position.
- [ ] One case runs without an image processor, and one in a backend request.
- [ ] The direction of a photo is metadata too. TYPO3 turns the photo when it
      creates a new file, so do not turn that file again. An original that you
      send without processing has to be turned before you remove its metadata.
- [ ] The code refuses a file that it cannot take apart. It does not send the
      original instead.

## IgnoreValidation Annotation Risks

```php
<?php
declare(strict_types=1);

use TYPO3\CMS\Extbase\Annotation\IgnoreValidation;
use TYPO3\CMS\Extbase\Mvc\Controller\ActionController;

// WARNING: @IgnoreValidation skips ALL validators on the argument.
// Use only for actions that display forms, never for actions that process data.

final class RegistrationController extends ActionController
{
    // SAFE: IgnoreValidation on "new" form display (no data persisted)
    #[IgnoreValidation(['value' => 'user'])]
    public function newAction(?\MyVendor\MyExt\Domain\Model\User $user = null): void
    {
        // Just display the empty form - no data processing
        $this->view->assign('user', $user ?? new User());
    }

    // VULNERABLE: IgnoreValidation on a create/update action
    // #[IgnoreValidation(['value' => 'user'])]
    // public function createAction(User $user): void
    // {
    //     // User input NOT validated - can contain invalid/malicious data
    //     $this->userRepository->add($user);
    // }

    // SECURE: Let validation run on data-processing actions
    public function createAction(\MyVendor\MyExt\Domain\Model\User $user): void
    {
        // Extbase validates $user against model validators before this runs
        $this->userRepository->add($user);
        $this->redirect('list');
    }
}
```

## Content Security in TypoScript

```typoscript
# Configure Content Security Policy headers via TypoScript
config {
    additionalHeaders {
        10 {
            header = Content-Security-Policy
            # Strict CSP: only allow same-origin resources
            header.value = default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'
        }
        20 {
            header = X-Content-Type-Options
            header.value = nosniff
        }
        30 {
            header = X-Frame-Options
            header.value = SAMEORIGIN
        }
        40 {
            header = Referrer-Policy
            header.value = strict-origin-when-cross-origin
        }
        50 {
            header = Permissions-Policy
            header.value = camera=(), microphone=(), geolocation=()
        }
    }
}

# TYPO3 v12+ CSP integration (backend and frontend)
# Configured in sites/<identifier>/csp.yaml or ext_localconf.php
```

```php
<?php
declare(strict_types=1);

// TYPO3 v12+ Content Security Policy API
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Directive;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Mutation;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\MutationCollection;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\MutationMode;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\Scope;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\SourceKeyword;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\SourceScheme;
use TYPO3\CMS\Core\Security\ContentSecurityPolicy\UriValue;

// In ext_localconf.php or Configuration/ContentSecurityPolicies.php:
return \TYPO3\CMS\Core\Security\ContentSecurityPolicy\Map::fromArray([
    Scope::frontend() => new MutationCollection(
        new Mutation(
            MutationMode::Extend,
            Directive::DefaultSrc,
            SourceKeyword::Self,
        ),
        new Mutation(
            MutationMode::Extend,
            Directive::ScriptSrc,
            SourceKeyword::Self,
        ),
    ),
]);
```

## Backend Module Access Control

```php
<?php
declare(strict_types=1);

// Backend module registration with access control (TYPO3 v12+)
// In Configuration/Backend/Modules.php:
return [
    'my_module' => [
        'parent' => 'web',
        'position' => ['after' => 'web_info'],
        'access' => 'admin',  // Restrict to admin users
        // Or: 'access' => 'user,group'  // Authenticated backend users
        'labels' => 'LLL:EXT:my_ext/Resources/Private/Language/locallang_mod.xlf',
        'extensionName' => 'MyExt',
        'controllerActions' => [
            \MyVendor\MyExt\Controller\AdminController::class => [
                'list', 'show',
            ],
        ],
    ],
];

// Additional permission checks within controller
use TYPO3\CMS\Core\Authentication\BackendUserAuthentication;

final class AdminController extends ActionController
{
    public function listAction(): ResponseInterface
    {
        $backendUser = $GLOBALS['BE_USER'];

        // Check specific table permissions
        if (!$backendUser->check('tables_select', 'tx_myext_domain_model_record')) {
            throw new \RuntimeException('Access denied: no permission to read records');
        }

        // Check custom permission
        if (!$backendUser->check('custom_options', 'tx_myext:manage_settings')) {
            throw new \RuntimeException('Access denied: insufficient permissions');
        }

        $records = $this->recordRepository->findAll();
        $this->view->assign('records', $records);

        return $this->htmlResponse();
    }
}
```

## Detection Patterns for TYPO3

```php
// Grep patterns for TYPO3 security issues:
$typo3Patterns = [
    '->quote\(',                        // Using quote() instead of createNamedParameter() (fine for constant literals)
    'executeStatement\(\s*[\'"]\s*[Ss][Ee][Ll][Ee][Cc][Tt]', // Counting a SELECT via affected rows; usually concatenated SQL too
    'allowAllProperties',               // Disabling trusted properties
    'IgnoreValidation.*create',         // IgnoreValidation on write actions
    'IgnoreValidation.*update',         // IgnoreValidation on write actions
    'IgnoreValidation.*delete',         // IgnoreValidation on write actions
    '\$_FILES\[',                       // Direct file access bypassing FAL
    'move_uploaded_file',               // Direct upload bypassing FAL
    'GeneralUtility::_GP\(',            // Accessing GET/POST directly (deprecated)
    'GeneralUtility::_GET\(',           // Accessing GET directly (deprecated)
    'GeneralUtility::_POST\(',          // Accessing POST directly (deprecated)
    '\$GLOBALS\[.TSFE.\].*cObj->data',  // Direct TypoScript data access
];
```

---

## TYPO3 v14.3 LTS security audit checklist

v14.3 LTS (released 2026-04-21) brings several security-relevant changes that should appear on any v13→v14 audit:

### AUDIT-001: Important #109585 — Serialized credential data in `be_users`

**Severity:** HIGH (plaintext credentials persisted in DB)
**Applies to:** any TYPO3 site that ran v14.2 at any point.

During v14.2 runtime, backend-user password changes could persist serialized plaintext password fields into `be_users.uc` / `user_settings` columns.

**Detection (SQL):**
```sql
SELECT uid, username FROM be_users
WHERE uc LIKE '%password%' OR user_settings LIKE '%password%';
```

**Remediation:** Install Tool → Upgrade → Upgrade Wizards → run the v14.3-provided wizard that unserializes, strips password fields, and re-serializes. Wizard appears automatically when applicable.

**Citation:** [Important #109585](https://docs.typo3.org/c/typo3/cms-core/main/en-us/Changelog/14.3/Important-109585-SerializedCredentialDataInBeUsersDatabaseTable.html)

### AUDIT-002: HMAC algorithm strengthened (SHA1 → SHA256)

**Severity:** MEDIUM (cryptographic hygiene)
**Applies to:** all extensions calling `GeneralUtility::hmac()` or `HashService`.

v14.0 strengthened the HMAC algorithm family from SHA1 to SHA256 (Breaking [#106307](https://forge.typo3.org/issues/106307)). Persisted HMACs minted under v13 will no longer validate.

**Detection (grep):**
```bash
grep -rn 'GeneralUtility::hmac(\|HashService' Classes/ --include='*.php'
grep -rn 'Extbase\\Security\\Cryptography\\HashService' Classes/ --include='*.php'
```

**Remediation:** migrate callers to `TYPO3\CMS\Core\Crypto\HashService`; force regeneration of any persisted HMACs.

### AUDIT-003: Extbase `HashService` removed (for v14 targets)

**Severity:** HIGH (broken code in v14)
**Applies to:** extensions declaring `typo3/cms-core: ^14`.

`TYPO3\CMS\Extbase\Security\Cryptography\HashService` is **removed in v14** (part of #105377 umbrella). Any extension claiming v14 support that still references it will crash.

**Remediation:** replace with `TYPO3\CMS\Core\Crypto\HashService`. For symmetric-encryption use cases, use the new cipher service (Feature [#108002](https://docs.typo3.org/c/typo3/cms-core/main/en-us/Changelog/14.0/Feature-108002-SymmetricEncryptionAndDecryptionOfData.html)).

### AUDIT-004: Recommended controls — `#[Authorize]` and `#[RateLimit]`

**Severity:** MEDIUM (defense-in-depth)
**Applies to:** Extbase controllers handling login, password reset, import/export, registration.

v14.2+ ships [`#[Authorize]`](https://docs.typo3.org/c/typo3/cms-core/main/en-us/Changelog/14.2/Feature-107826-IntroduceExtbaseActionAuthorizationLogic.html) (`requireLogin`, `requireGroups`) and [`#[RateLimit]`](https://docs.typo3.org/c/typo3/cms-core/main/en-us/Changelog/14.2/Feature-108982-NewExtbaseAttributeForRateLimitingControllerActions.html) attributes, integrated with TYPO3's unified rate-limiter factory (Feature [#109080](https://docs.typo3.org/c/typo3/cms-core/main/en-us/Changelog/14.2/Feature-109080-UnifiedRateLimiterFactoryWithAdminOverrides.html)).

**Audit:**
```bash
grep -rn '#\[Authorize\|#\[RateLimit' Classes/Controller --include='*.php'
```

Missing attributes on sensitive endpoints → **recommended finding** (not a vulnerability). For v13+v14 dual compatibility, runtime `class_exists()` guards don't work on attributes (attributes are declarative syntax). Ship polyfill stub classes for v13 so the `use` + `#[…]` constructs parse cleanly on both versions; see `typo3-conformance-skill` `references/v13-v14-dual-compatibility.md` for the concrete pattern.

### AUDIT-005: TypoScript `userFunc` allow-list (#108054)

**Severity:** LOW (hardening)
**Applies to:** sites using TypoScript or TSconfig callables.

Breaking #108054 requires explicit allow-listing via `$GLOBALS['TYPO3_CONF_VARS']['SYS']['allowedFunctions']['typoscript']`. Unlisted callables are silently ignored.

**Detection:** cross-reference TypoScript `userFunc`/`preUserFunc`/`postUserFunc` references against `ext_localconf.php` allow-lists.

### AUDIT-006: SRI + CSP preferences (v14.2+)

- v14.2 adds automatic SRI hash resolution (Feature [#109187](https://docs.typo3.org/c/typo3/cms-core/main/en-us/Changelog/14.2/Feature-109187-IntegrityPropertyAndAutomaticSRIResolving.html)) and `integrity` for CSS includes.
- `useNonce` in `f:asset:css`/`script` deprecated (Deprecation [#100887](https://docs.typo3.org/c/typo3/cms-core/main/en-us/Changelog/14.2/Deprecation-100887-DeprecateUseNonceArgumentOfAssetViewHelpers.html)) — prefer CSP hashes.

**Audit:** if the project has an active CSP policy, verify migration from nonce-based allow-lists to hash-based.

---
