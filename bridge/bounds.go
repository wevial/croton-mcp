package bridge

const (
	defaultMaxSearchResults  = 50
	hardMaxSearchResults     = 250
	defaultMaxFolderResults  = 200
	hardMaxFolderResults     = 1000
	defaultMaxBodyBytes      = 256 * 1024
	hardMaxBodyBytes         = 1024 * 1024
	defaultMaxThreadMessages = 20
	hardMaxThreadMessages    = 100
	defaultMaxThreadFetches  = 30
	hardMaxThreadFetches     = 100
	defaultMaxPreviewChars   = 200
	hardMaxPreviewChars      = 1000
	defaultMaxOutputBytes    = 100000
	hardMaxOutputBytes       = 400000
	defaultReadSessions      = 1
	maxReadSessions          = 4
	defaultActiveReads       = 3
	maxActiveReads           = 4
	maxWaitingReads          = 8
	maxReadBudgetMs          = 10000
	maxMailboxNameBytes      = 512
	maxSearchTermBytes       = 1024
	maxAttachmentNameBytes   = 255
	maxSenderAlternatives    = 4
	maxAlternativeTermBytes  = 255
)

// Bounds contains the effective finite limits used by bridge operations.
type Bounds struct {
	MaxSearchResults   int
	MaxFolderResults   int
	MaxBodyBytes       int
	MaxHeaderBytes     int
	MaxMimeParts       int
	MaxAttachmentCount int
	MaxThreadMessages  int
	MaxThreadFetches   int
	MaxPreviewChars    int
	MaxOutputBytes     int
	// ReadSessions is how many authenticated Bridge connections independent
	// reads may lease at once.
	ReadSessions int
	// ActiveReads caps the public HTTP reads holding a session, beneath
	// ReadSessions, and WaitingReads how many more may wait for one.
	// QueueTimeoutMs bounds a public read from when its headers were read to
	// its session, and ReadTimeoutMs its Bridge work from then on.
	ActiveReads    int
	WaitingReads   int
	QueueTimeoutMs int
	ReadTimeoutMs  int
	// DraftTimeoutMs bounds one draft APPEND, one SMTP submission, and an
	// HTTP call that saves a draft or submits mail from request start. It is
	// the explicit
	// imap.commandTimeoutMs, or defaultDraftTimeout when that is omitted or 0.
	DraftTimeoutMs int
}

// BoundsPatch applies caller-selected values over the immutable defaults.
type BoundsPatch struct {
	MaxSearchResults   *int `json:"maxSearchResults,omitempty"`
	MaxFolderResults   *int `json:"maxFolderResults,omitempty"`
	MaxBodyBytes       *int `json:"maxBodyBytes,omitempty"`
	MaxHeaderBytes     *int `json:"maxHeaderBytes,omitempty"`
	MaxMimeParts       *int `json:"maxMimeParts,omitempty"`
	MaxAttachmentCount *int `json:"maxAttachmentCount,omitempty"`
	MaxThreadMessages  *int `json:"maxThreadMessages,omitempty"`
	MaxThreadFetches   *int `json:"maxThreadFetches,omitempty"`
	MaxPreviewChars    *int `json:"maxPreviewChars,omitempty"`
	MaxOutputBytes     *int `json:"maxOutputBytes,omitempty"`
	ReadSessions       *int `json:"readSessions,omitempty"`
	ActiveReads        *int `json:"activeReads,omitempty"`
	WaitingReads       *int `json:"waitingReads,omitempty"`
	QueueTimeoutMs     *int `json:"queueTimeoutMs,omitempty"`
	ReadTimeoutMs      *int `json:"readTimeoutMs,omitempty"`
}

// Int returns a pointer suitable for a BoundsPatch literal.
func Int(value int) *int {
	return &value
}

func mergeBounds(patch BoundsPatch) (Bounds, error) {
	if patch.MaxHeaderBytes != nil && *patch.MaxHeaderBytes == 0 {
		return Bounds{}, errorCode(CodeBoundsExceeded)
	}
	// Each read session is another Bridge login, and the read queue's
	// limits bound remote work, so their ranges are refused rather than
	// clamped.
	bounds := Bounds{ReadSessions: defaultReadSessions, ActiveReads: defaultActiveReads, WaitingReads: maxWaitingReads, QueueTimeoutMs: maxReadBudgetMs, ReadTimeoutMs: maxReadBudgetMs}
	for _, field := range [...]struct {
		input          *int
		output         *int
		floor, ceiling int
	}{
		{patch.ReadSessions, &bounds.ReadSessions, 1, maxReadSessions},
		{patch.ActiveReads, &bounds.ActiveReads, 1, maxActiveReads},
		{patch.WaitingReads, &bounds.WaitingReads, 0, maxWaitingReads},
		{patch.QueueTimeoutMs, &bounds.QueueTimeoutMs, 1, maxReadBudgetMs},
		{patch.ReadTimeoutMs, &bounds.ReadTimeoutMs, 1, maxReadBudgetMs},
	} {
		if field.input == nil {
			continue
		}
		if *field.input < field.floor || *field.input > field.ceiling {
			return Bounds{}, errorCode(CodeBoundsExceeded)
		}
		*field.output = *field.input
	}
	for _, field := range [...]struct {
		input             *int
		output            *int
		fallback, ceiling int
	}{
		{patch.MaxSearchResults, &bounds.MaxSearchResults, defaultMaxSearchResults, hardMaxSearchResults},
		{patch.MaxFolderResults, &bounds.MaxFolderResults, defaultMaxFolderResults, hardMaxFolderResults},
		{patch.MaxBodyBytes, &bounds.MaxBodyBytes, defaultMaxBodyBytes, hardMaxBodyBytes},
		{patch.MaxHeaderBytes, &bounds.MaxHeaderBytes, defaultMaxHeaderBytes, maximumMaxHeaderBytes},
		{patch.MaxMimeParts, &bounds.MaxMimeParts, defaultMaxMIMEParts, maximumMaxMIMEParts},
		{patch.MaxAttachmentCount, &bounds.MaxAttachmentCount, defaultMaxAttachmentCount, maximumMaxAttachmentCount},
		{patch.MaxThreadMessages, &bounds.MaxThreadMessages, defaultMaxThreadMessages, hardMaxThreadMessages},
		{patch.MaxThreadFetches, &bounds.MaxThreadFetches, defaultMaxThreadFetches, hardMaxThreadFetches},
		{patch.MaxPreviewChars, &bounds.MaxPreviewChars, defaultMaxPreviewChars, hardMaxPreviewChars},
		{patch.MaxOutputBytes, &bounds.MaxOutputBytes, defaultMaxOutputBytes, hardMaxOutputBytes},
	} {
		if field.input == nil {
			*field.output = field.fallback
			continue
		}
		if *field.input < 0 {
			return Bounds{}, errorCode(CodeBoundsExceeded)
		}

		*field.output = min(*field.input, field.ceiling)
	}

	return bounds, nil
}
