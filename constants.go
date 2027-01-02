package arcjet

// Bot category identifiers for use with BotOptions.Allow and BotOptions.Deny.
//
// Categories group well-known bots so a single entry covers many user agents.
// Pass these alongside any specific bot identifiers from
// https://arcjet.com/bot-list. Strings are still accepted; these constants
// exist for autocomplete and to catch typos at compile time.
const (
	BotCategoryAcademic    = "CATEGORY:ACADEMIC"
	BotCategoryAdvertising = "CATEGORY:ADVERTISING"
	BotCategoryAI          = "CATEGORY:AI"
	// BotCategoryAIAgent is the part of BotCategoryAI that fetches a page on
	// demand for a person, such as ChatGPT-User, Claude-User, or a coding agent.
	// Every member is also in BotCategoryAI.
	BotCategoryAIAgent      = "CATEGORY:AI_AGENT"
	BotCategoryAmazon       = "CATEGORY:AMAZON"
	BotCategoryApple        = "CATEGORY:APPLE"
	BotCategoryArchive      = "CATEGORY:ARCHIVE"
	BotCategoryBotnet       = "CATEGORY:BOTNET"
	BotCategoryFeedFetcher  = "CATEGORY:FEEDFETCHER"
	BotCategoryGoogle       = "CATEGORY:GOOGLE"
	BotCategoryMeta         = "CATEGORY:META"
	BotCategoryMicrosoft    = "CATEGORY:MICROSOFT"
	BotCategoryMonitor      = "CATEGORY:MONITOR"
	BotCategoryOptimizer    = "CATEGORY:OPTIMIZER"
	BotCategoryPreview      = "CATEGORY:PREVIEW"
	BotCategoryProgrammatic = "CATEGORY:PROGRAMMATIC"
	BotCategorySearchEngine = "CATEGORY:SEARCH_ENGINE"
	// BotCategorySecurityScanner is security testing tools, such as sqlmap, ffuf
	// and Nmap.
	BotCategorySecurityScanner = "CATEGORY:SECURITY_SCANNER"
	BotCategorySlack           = "CATEGORY:SLACK"
	BotCategorySocial          = "CATEGORY:SOCIAL"
	BotCategoryTool            = "CATEGORY:TOOL"
	BotCategoryUnknown         = "CATEGORY:UNKNOWN"
	BotCategoryVercel          = "CATEGORY:VERCEL"
	BotCategoryWebhook         = "CATEGORY:WEBHOOK"
	BotCategoryYahoo           = "CATEGORY:YAHOO"
)

// Email type identifiers for use with EmailOptions.Allow and EmailOptions.Deny.
const (
	EmailTypeDisposable  EmailType = "DISPOSABLE"
	EmailTypeFree        EmailType = "FREE"
	EmailTypeInvalid     EmailType = "INVALID"
	EmailTypeNoMXRecords EmailType = "NO_MX_RECORDS"
	EmailTypeNoGravatar  EmailType = "NO_GRAVATAR"
)

// Sensitive information entity type identifiers for use with
// SensitiveInfoOptions.Allow, SensitiveInfoOptions.Deny,
// GuardSensitiveInfoOptions.Allow, and GuardSensitiveInfoOptions.Deny.
// The on-device Rampart backend
// (github.com/arcjet/arcjet-go/sensitiveinfo/rampart, see
// [SensitiveInfoBackend]) detects all of them. Without a backend only the first
// four are detected.
const (
	SensitiveInfoEmail            EntityType = "EMAIL"
	SensitiveInfoPhoneNumber      EntityType = "PHONE_NUMBER"
	SensitiveInfoIPAddress        EntityType = "IP_ADDRESS"
	SensitiveInfoCreditCardNumber EntityType = "CREDIT_CARD_NUMBER"

	SensitiveInfoURL              EntityType = "URL"
	SensitiveInfoSSN              EntityType = "SSN"
	SensitiveInfoGivenName        EntityType = "GIVEN_NAME"
	SensitiveInfoSurname          EntityType = "SURNAME"
	SensitiveInfoTaxID            EntityType = "TAX_ID"
	SensitiveInfoBankAccount      EntityType = "BANK_ACCOUNT"
	SensitiveInfoRoutingNumber    EntityType = "ROUTING_NUMBER"
	SensitiveInfoGovernmentID     EntityType = "GOVERNMENT_ID"
	SensitiveInfoPassport         EntityType = "PASSPORT"
	SensitiveInfoDriversLicense   EntityType = "DRIVERS_LICENSE"
	SensitiveInfoBuildingNumber   EntityType = "BUILDING_NUMBER"
	SensitiveInfoStreetName       EntityType = "STREET_NAME"
	SensitiveInfoSecondaryAddress EntityType = "SECONDARY_ADDRESS"
	SensitiveInfoCity             EntityType = "CITY"
	SensitiveInfoState            EntityType = "STATE"
	SensitiveInfoZipCode          EntityType = "ZIP_CODE"
)

// Content moderation categories reported in
// GuardModerateContentResult.DetectedCategories. Arcjet may add categories, so
// match on these without assuming the list is complete.
const (
	ModerationCategorySexuallyExplicit ModerationCategory = "SEXUALLY_EXPLICIT"
	ModerationCategoryMisconduct       ModerationCategory = "MISCONDUCT"
	ModerationCategoryHateSpeech       ModerationCategory = "HATE_SPEECH"
	ModerationCategoryInsults          ModerationCategory = "INSULTS"
)
