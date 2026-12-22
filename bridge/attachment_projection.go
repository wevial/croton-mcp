package bridge

import (
	"cmp"
	"errors"
	"maps"
	"mime"
	"slices"
	"strings"
)

type attachmentProjector struct {
	limits      NormalizeLimits
	parts       int
	attachments []AttachmentStructureEntry
	// leaves holds, at each attachments index, the section ReadAttachment
	// may save, or nil.
	leaves     []*attachmentLeaf
	truncation Truncation
}

// attachmentLeaf is one savable section: a single-part entity with an
// explicit attachment disposition, not a nested message, in base64 or 7bit.
// name is the one decoded name its Content-Disposition filename and
// Content-Type name give it under fileName, untruncated, or empty when they
// differ or either is not declared whole, and mediaType its bare media type.
type attachmentLeaf struct {
	part      []int
	encoding  string
	size      uint32
	name      string
	mediaType string
}

type projectedEntity struct {
	mediaType             string
	parameters            map[string]string
	disposition           string
	dispositionParameters map[string]string
	children              []bodyStructure
}

// An empty attachment list is complete only when no truncation flag is set.
func projectAttachmentStructure(structure bodyStructure, bounds Bounds) ([]AttachmentStructureEntry, Truncation, error) {
	projector, err := projectAttachments(structure, bounds)
	if err != nil {
		return nil, Truncation{}, err
	}

	return projector.attachments, projector.truncation, nil
}

// searchAttachments reports whether projectAttachmentStructure would list any
// attachment for structure, or nil when structure is missing or cannot be
// projected. named reports whether a listed filename, after strings.ToLower,
// contains name, which the caller has already lowered.
// complete is false when a filename could be missing from that list because
// structure cannot be projected or its projection was truncated.
func searchAttachments(structure bodyStructure, bounds Bounds, name string) (found *bool, named, complete bool) {
	attachments, truncation, err := projectAttachmentStructure(structure, bounds)
	if err != nil {
		return nil, false, false
	}
	listed := len(attachments) > 0
	for _, attachment := range attachments {
		if strings.Contains(strings.ToLower(attachment.Filename), name) {
			named = true
			break
		}
	}

	return &listed, named, !truncation.Any()
}

func projectAttachments(structure bodyStructure, bounds Bounds) (*attachmentProjector, error) {
	projector := &attachmentProjector{
		limits:      normalizedLimits(NormalizeLimits{MaxMIMEParts: bounds.MaxMimeParts, MaxAttachmentCount: bounds.MaxAttachmentCount}),
		attachments: []AttachmentStructureEntry{},
	}

	if err := projector.visit(structure, nil, ""); err != nil && !errors.Is(err, errMIMEPartsLimit) {
		return nil, err
	}

	return projector, nil
}

// Count only actual nodes, including a node omitted at the depth limit.
// parent is the enclosing multipart media type, empty at the root.
func (projector *attachmentProjector) visit(structure bodyStructure, part []int, parent string) error {
	if projector.parts >= projector.limits.MaxMIMEParts {
		projector.truncation.MIMEParts = true

		return errMIMEPartsLimit
	}
	projector.parts++

	if len(part) > projector.limits.MaxMIMEDepth {
		projector.truncation.MIMEDepth = true

		return nil
	}

	entity, err := structureEntity(structure)
	if err != nil {
		return err
	}

	filename := cmp.Or(entity.dispositionParameters["filename"], entity.parameters["name"])
	if entity.disposition == "attachment" || filename != "" {
		if metadata, ok := boundedAttachment(len(projector.attachments), projector.limits, &projector.truncation, filename, entity.mediaType, entity.disposition, entity.dispositionParameters["size"]); ok {
			projector.attachments = append(projector.attachments, AttachmentStructureEntry{AttachmentMetadata: metadata})
			projector.leaves = append(projector.leaves, savableLeaf(structure, entity, part, parent))
		}

		return nil
	}

	// Gluon, behind Bridge, renders an embedded message with a multipart body
	// as multipart/rfc822. Like message/rfc822, its contents stay opaque.
	if entity.mediaType == "message/rfc822" || entity.mediaType == "message/global" ||
		entity.mediaType == "multipart/rfc822" || entity.mediaType == "multipart/global" {
		projector.truncation.MIMEDepth = true

		return nil
	}

	for index, child := range entity.children {
		if err := projector.visit(child, append(slices.Clone(part), index+1), entity.mediaType); err != nil {
			return err
		}
	}

	return nil
}

// savableLeaf returns nil for an entity that is not an attachmentLeaf. Gluon
// renders a multipart entity without matching boundaries as a single part
// that keeps its multipart type, so a multipart type is never a leaf. A
// non-multipart message's body is section 1. A multipart/digest child is
// never a leaf: without its own Content-Type it is an embedded message, which
// Gluon reports as text/plain, so its BODYSTRUCTURE type cannot be trusted.
func savableLeaf(structure bodyStructure, entity projectedEntity, part []int, parent string) *attachmentLeaf {
	leaf, ok := structure.(*singlePartStructure)
	if !ok || parent == "multipart/digest" || entity.disposition != "attachment" || strings.HasPrefix(entity.mediaType, "message/") || strings.HasPrefix(entity.mediaType, "multipart/") {
		return nil
	}
	encoding := strings.ToLower(leaf.Encoding)
	if encoding != "base64" && encoding != "7bit" {
		return nil
	}
	if len(part) == 0 {
		part = []int{1}
	}

	name, _ := fileName(entity.dispositionParameters["filename"], entity.parameters["name"])
	if disposition := structure.Disposition(); !wholeParameter(disposition.Value, disposition.Params, "filename") ||
		!wholeParameter(leaf.Type+"/"+leaf.Subtype, leaf.Params, "name") {
		name = ""
	}

	return &attachmentLeaf{part: part, encoding: encoding, size: leaf.Size, name: name, mediaType: entity.mediaType}
}

func structureEntity(structure bodyStructure) (projectedEntity, error) {
	entity := projectedEntity{}
	mediaType := ""
	var parameters map[string]string

	switch part := structure.(type) {
	case *singlePartStructure:
		if part == nil {
			return projectedEntity{}, &NormalizeError{Code: errorCodeMalformedMIME}
		}

		mediaType = part.Type + "/" + part.Subtype
		parameters = part.Params
	case *multiPartStructure:
		if part == nil {
			return projectedEntity{}, &NormalizeError{Code: errorCodeMalformedMIME}
		}

		mediaType = "multipart/" + part.Subtype
		if part.Extended != nil {
			parameters = part.Extended.Params
		}
		entity.children = part.Children
	default:
		return projectedEntity{}, &NormalizeError{Code: errorCodeMalformedMIME}
	}

	var err error
	entity.mediaType, entity.parameters, err = parseStructureMediaType(mediaType, parameters)
	if err != nil {
		return projectedEntity{}, err
	}

	if value := structure.Disposition(); value != nil {
		entity.disposition, entity.dispositionParameters, err = parseStructureMediaType(value.Value, value.Params)
		if err != nil {
			return projectedEntity{}, err
		}
	}

	return entity, nil
}

var structureParameterEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// Quote values without re-encoding RFC 2231 keys or their continuations.
func parseStructureMediaType(base string, parameters map[string]string) (string, map[string]string, error) {
	header, ok := structureHeader(base, parameters)
	if !ok {
		return "", nil, &NormalizeError{Code: errorCodeMalformedMIME}
	}

	mediaType, parsed, err := mime.ParseMediaType(header)
	if err != nil {
		return "", nil, &NormalizeError{Code: errorCodeMalformedMIME}
	}

	return mediaType, parsed, nil
}

// structureHeader rebuilds one header value from a BODYSTRUCTURE type or
// disposition and its parameters, each value quoted.
func structureHeader(base string, parameters map[string]string) (string, bool) {
	if strings.ContainsRune(base, ';') {
		return "", false
	}

	var header strings.Builder
	header.WriteString(base)
	for _, key := range slices.Sorted(maps.Keys(parameters)) {
		if !structureParameterToken(key) {
			return "", false
		}

		header.WriteString("; ")
		header.WriteString(key)
		header.WriteString(`="`)
		header.WriteString(structureParameterEscaper.Replace(parameters[key]))
		header.WriteString(`"`)
	}

	return header.String(), true
}

// wholeParameter reports whether fileParam, among the BODYSTRUCTURE
// parameters of base, is absent or declared once under draftFileParameter:
// plainly, as one extended value or as complete sections that all decode, so
// decoding dropped no part of it.
func wholeParameter(base string, parameters map[string]string, fileParam string) bool {
	header, ok := structureHeader(base, parameters)
	if !ok {
		return false
	}
	_, _, ok = draftFileParameter(header, fileParam)
	return ok
}

// structureParameterToken reports whether key is an RFC 2045 token, which
// admits the stars of RFC 2231 parameter names.
func structureParameterToken(key string) bool {
	if key == "" {
		return false
	}

	for index := 0; index < len(key); index++ {
		character := key[index]
		if character <= ' ' || character >= 0x7f || strings.IndexByte(`()<>@,;:\"/[]?=`, character) >= 0 {
			return false
		}
	}

	return true
}
