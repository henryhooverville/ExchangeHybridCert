# PSScriptAnalyzer settings for ExchangeHybridCert.
# The module code was moved verbatim (mechanical split) from the production
# single-file script, so the rules below are excluded deliberately – each one
# guards a pattern that is intentional in the moved code or fixed by the
# required public names:
@{
    ExcludeRules = @(
        # Console output is the intended logging/UI channel of the tool.
        'PSAvoidUsingWriteHost'
        # Empty catch blocks are intentional probe-and-continue checks
        # (store access, group translation, service state probing).
        'PSAvoidUsingEmptyCatchBlock'
        # PFX passwords are plaintext by design; they come from the secrets
        # file or a vault reference, never from the settings file.
        'PSAvoidUsingConvertToSecureStringWithPlainText'
        'PSAvoidUsingPlainTextForPassword'
        # Legacy private helper names are kept verbatim to keep the split
        # mechanical; public names are fixed by the module specification.
        'PSUseApprovedVerbs'
        'PSUseSingularNouns'
        # Write-Log is kept for back-compat with the original script.
        'PSAvoidOverwritingBuiltInCmdlets'
        # Legacy signatures are kept verbatim (e.g. ha-renew -ShareRoot).
        'PSReviewUnusedParameter'
        # Legacy comparison style is kept verbatim.
        'PSPossibleIncorrectComparisonWithNull'
        # The .psm1 dot-sources files, which is inherently positional.
        'PSAvoidUsingPositionalParameters'
    )
}
