# ltr8-bytes-go — RFC 4648 base encodings

A Go package, `octets`, that reads and writes base64, base64url, base32 and base16, as RFC 4648
defines them, strictly, and holds a read to a number of octets.

`format.go` holds the `Format`, its options, its reads and writes and the caller's refusals,
`encoding.go` the `Encoding` and the write of octets, `parse.go` the strict scan, the count and the
decoders, over a `string` or a `[]byte` alike, and `errors.go` the refusals. Its one dependency
is ltr8-unicode-units 1.0.1, for the count of code points: the value is the language's own, a
`[]byte` for the octets and a `string` for the text, and the package never hands a read to the
standard library's decoders, which skip a line break and take more than RFC 4648's text. It writes
with the standard library's encoders, which write what the RFC writes.

`README.md` is the account a consumer reads.

This repository is the Go port of the ltr8-bytes project, one library in several languages,
managed from its hub, `../ltr8-bytes` ([ltr8-io/ltr8-bytes](https://github.com/ltr8-io/ltr8-bytes)).
The hub holds what every port shares:

- the issues, for every port: this repository takes none and keeps no list of outstanding work;
- `conformance/` — the suite that says the ports agree;
- `docs/surface.md` — each question's name in each language;
- `docs/differences.md` — the differences that are deliberate;
- `docs/releasing.md` — the rules every release keeps.

Five rules are the project's:

- **No port is the reference.** Where two ports differ is settled by RFC 4648, and never by what
  another port answers. What the hub does not answer is asked there.
- **The value's type is the language's, where it has one**: `[]byte` and `string`. The package
  defines no type for either. It reads the text itself and adds what the language lacks as
  functions over them.
- **A read refuses with a typed error** that carries a stable reason and an index, or the option
  broken. They are the contract between ports; the message is this port's own.
- **A change starts from an issue at the hub**, which a commit and a pull request name as
  `Refs ltr8-io/ltr8-bytes#N` and never close: an issue that names ports is closed at the hub,
  when its fix is released in every port it names. No issue is opened here, and no pull request
  is taken from outside the project (`CONTRIBUTING.md`): a change is made in every port at once.
- **The `MAJOR.MINOR` is the project's**, the same in every port, and the patch is this port's own.
  No file of the build holds this module's version:
  a Go module's version is its tag, and the owner agrees one first.

## Build

**This list is the CI job, in order** (`.github/workflows/ci.yml`).

```bash
./scripts/fetch-references.sh      # the hub's suite, at its pinned commit
test -z "$(gofmt -l .)"
go mod tidy -diff
go vet ./...
go test ./...
go test -run '^$' -fuzz FuzzParse -fuzztime 30s -fuzzminimizetime 10x .
go test -race -run '^TestAFormatIsSafeForConcurrentUse$' .  # one format shared
GOARCH=386 go test ./...           # where an int has 32 bits; it runs on x86 alone
```

CI runs the job on Go 1.26.0, the oldest `go.mod` admits, named `Go 1.26`, and on the newest 1.27,
named `Go 1.27`. `GOTOOLCHAIN=go1.26.0 go test ./...` runs another Go than the one installed.
`go test -run '^$' -bench .` times a read of each kind at the greatest numbers of octets that the
options admit, and a refusal of each kind over a text of that size. A row of refusals checks the
reason and the index of what it times, before the clock, and its text is of whole quanta of its own
encoding, so that no row times another refusal. The call alone is in the clock.

The suite is pinned by its commit in `scripts/fetch-references.sh`, which writes it to the
checkout's `PIN`, and moving it is a change like any other. **A suite that is not fetched fails the
tests**, and is never skipped. The reader's plants run the hub's own tool on `python3`, or on the
Python that `LTR8_HUB_TOOLS_PYTHON` names, of 3.13 or later; a tool that fails fails the test.
`LTR8_HUB_BYTES` names another checkout of the hub, so that this port is tested on a change to the
suite before the pin moves. A text that the fuzzing finds at fault is written to `testdata/fuzz/`,
and is committed with the fix.

## A change

All work goes through a pull request: a branch off `main`, a pull request against `main`, and
nothing committed to `main` directly. A commit to a branch waits for nothing. A pull request of code
is assessed by an agent that did not write it. The manager merges it.

Before a pull request, run these and report the results:

1. **The CI job, every step and in its order** (Build), on both versions of Go. Count the cases the
   suite's reader ran, and those it skipped.
2. **A rule that an invariant names is broken, and its test is seen to fail.** A fix's test fails
   without the fix.
3. **Comments in every edited file say why, never what** (Conventions).
4. **`README.md`, `CHANGELOG.md` and the invariants below say what the library now does.** A figure
   of the README is measured again.
5. **A change to the surface is a change to the hub's `docs/surface.md` too**, and a difference
   from the other ports is an entry of its `docs/differences.md`.

A commit ends with `Refs ltr8-io/ltr8-bytes#N`, where the hub has an issue, then the co-author
line. CI is matched to the head commit: `gh run list --commit "$(git rev-parse HEAD)"`.

## Releasing

A release waits for the owner's word. **A tag `vX.Y.Z` is the release**: there is no registry to
hold it for a review, and Go's module proxy keeps for good the first copy it is asked for. So no tag
is made here before that word. A Go port is tagged with a minor or major version only when every
port of the project is ready, and with a patch when it is ready itself.

1. A pull request gives `CHANGELOG.md`'s section its version and day, and takes from the README
   that nothing is released, with the `go get ltr8.io/bytes@v<version>` line in its place. No file
   of the build changes. What is wrong in it cannot be
   mended after the tag, the day among it.
2. CI is green for its merge commit on `main`, matched by SHA. That commit is tagged `v<version>`
   on the owner's word, and pushing the tag is the owner's own act. A tag is never moved or used
   again, and there is no `release.yml`: a workflow on the tag would come after it is public.
3. After the tag, the proxy is asked once, which lists the version and brings it to pkg.go.dev:
   `GOPROXY=proxy.golang.org go list -m ltr8.io/bytes@v<version>`.

The rest, a bad version's retraction among it, is in the standards' `docs/port-setup.md`, Go,
Release.

## Conventions

- Go 1.26.0 and one dependency, ltr8-unicode-units 1.0.1, for the tests too. No `unsafe` but in
  `guard_test.go` and the shared reader of `hubsuite/`, which knows a string by its memory.
- **A comment says why, never what.** Present tense, current contract: no dates, no "used to", no
  "no longer". An edit deletes the comments it makes untrue. A doc comment of the public surface is
  the one place a comment says what.
- A behaviour is pinned by a test that asserts results exactly, and a message is compared whole.
- No test reads a clock: a rule that a read looks no further than a place is held by giving the
  inner function no more of the text. A time is measured by a benchmark, with the call alone in
  the clock.
- No literal control, BOM, NEL, LS or PS character in source or tests: an escape. A character
  beyond ASCII in a Go source is an escape too.
- Prose wraps at 100 columns, tables and URLs apart. `gofmt` wraps no line, so the length of a
  comment is held by `TestLinesAreWithin100Columns`.
- The least is public (`TestThePublicSurface`): a function can be added after 1.0.0 and not removed.

## Invariants

Each is easy to break silently; the test that holds it is named.

- **Every case of the hub's suite runs and passes**, but the 64 of a lone surrogate
  (`TestTheSuitePasses`). The port declares that it lacks `lone_surrogates`: its text is bytes, and
  a lone surrogate has none. The 64 are asked with the three bytes of U+FFFD in place of each
  surrogate, read from the fetched suite, and give each case's answer
  (`TestWhatLooksLikeALoneSurrogate`). It has `octets`, since a string holds any octets and the
  reads of a `[]byte` take them, and `allow_missing_padding`, and runs the cases of each. The suite
  is asked by the reader of case format version 3 in `hubsuite/`, of package `hubsuite_test`, of
  tests alone. Its `adapter_test.go` is the one file of it that names this library: it states the
  library as the reader asks it, and the figures of the run at the pin, each entry point's questions
  exactly. Every other file of `hubsuite/` is the same in every Go port of the family, and names no
  library (`TestTheSharedFilesNameNoLibrary`). Each case is asked of every read in each of its
  forms, a string, a range of one among octets of no UTF-8 and among characters the format reads,
  and octets whole, among others, with room past them and cut at their end, an index into octets
  among them; of the format of its options, of the standard one where it has none, and of one made
  with the reader's caller refusals; of `AppendString`; and an accepted value of every write, into a
  destination with room and into a full one. The adapter's `More` asks each read into a destination
  and each count of every case's text, held to what `Parse` answers. The sizes that no case holds, a
  text and a write of 16 MiB and of 128 MiB and one octet more, are held by
  `TestTheSizesTheHubStates`, which the adapter names. The line states every figure
  (`TestTheLineStatesEveryFigure`). The figures are those a count of the case files makes
  (`TestTheFiguresAreCountedFromTheCases`), and a run is held to them exactly
  (`TestTheFiguresOfTheAdapterAreHeld`). The suite is at its pin, and a checkout at another commit
  or of none is a fault, never a skip; a git checkout is held by its HEAD and its status
  (`TestACheckoutAtAnotherCommitOrNoneIsAFault`, `TestAGitCheckoutIsHeldByItsCommitAndItsStatus`,
  `TestTheEnvironmentNamesACheckoutHeldToThePin`, `TestTheScriptFetchesThePin`,
  `TestNoTestIsSkipped`). The shared `TestMain` refuses a `-run` or a `-skip` that leaves out
  `TestTheSuitePasses`, and `-short`, so that one test is run beside it, as
  `go test -run 'TestTheSuitePasses|TestName' ./hubsuite/`
  (`TestASelectionThatLeavesOutTheSuiteIsRefused`). An allowed difference is judged both ways
  (`TestAnAllowedDifferenceIsJudgedBothWays`).
- **The reader fails what is wrong.** Each plant of the hub's own tool, of an answer, of a layout
  and of a write, fails it by the hold its note names (`TestEachPlantOfTheHubFailsByItsHold`), and
  so does each table of the README it reads, planted (`TestEachTableOfTheReadmeIsHeldBothWays`).
  Each entry point planted wrong, or left out, fails its case, and so does the library's refusal in
  place of the reader's caller refusal (`TestEachEntryPlantedWrongFails`,
  `TestEachEntryLeftOutFails`, `TestALibraryRefusalInPlaceOfACallersFails`). The reader's own tests
  ask a made-up library of `hubsuite/madeup_test.go` through a made-up hub, and plant a fault of
  each hold in it: an answer, a refusal held whole, nothing of the input in a refusal of a read or a
  write, a caller's refusal handed what the shape names, a spelling out of bounds and its read back,
  ranges and octets as Go has them, checks that agree, and a difference
  (`TestTheMadeUpSuitePasses`, `TestEachFaultOfTheLibraryFailsByItsHold`,
  `TestEveryPlantIsOfTheLibrary`, `TestAWritersReasonGivenAsALimitIsHeldByName`,
  `TestTheEntriesOfTheMadeUpLibraryAreHeld`, `TestTheMadeUpFiguresAreCountedFromTheCases`,
  `TestEachTableOfTheMadeUpReadmeIsHeldBothWays`, `TestTheListingIsHeldToTheReadmeBothWays`,
  `TestAMadeUpCheckoutAtAnotherCommitIsAFault`, `TestAMadeUpDifferenceIsHeldBothWays`,
  `TestEachExportIsAskedOrSetAside`, `TestWhatIsNotHeldIsListed`,
  `TestARefusalOfAnotherPackageIsAFault`, `TestTheSurroundingsOfARangeAreHeld`,
  `TestAQuestionTheShapeDoesNotAskIsAFault`, `TestEachArgumentTheShapeNamesIsHanded`,
  `TestAWriteThatIsAFunctionIsNamedForIt`, `TestARefusalThatWrapsIsHeldToWhatTheAdapterStates`,
  `TestACaseSkippedByTwoDeclarationsIsCountedOnce`,
  `TestAnAnswerPlantedOnASkippedCaseIsPlantedAgain`, `TestTheFormsOfAReadAreHeld`,
  `TestABoundHandedIsHeldThoughTheAdapterReadsItNot`, `TestTheFigureOfAnOptionIsHeld`,
  `TestContinuesAreHeldToCharactersTheFormatReads`, `TestAWriteWithNoSpellingIsListed`,
  `TestAFigureOfNoNameAskedIsAFault`, `TestOctetsAreCountedByMaximalSubparts`,
  `TestThePartsHiddenAreHeldOfAReadThatIsAFunction`, `TestAStringOfBase16IsReadAsOctets`,
  `TestAWriteThatIsAFunctionAnswersAText`, `TestTheProseOfTheLengthsIsHeldOfMaxLengthAlone`,
  `TestTheCountedFiguresHoldEachName`, `TestEachPartOfARefusalAndAValueIsHeld`,
  `TestALengthRowWithAnOptionHoldsTheCasesThatSetIt`,
  `TestALimitOfTwoEndsHoldsATextToTheEndItBreaks`, `TestTwoMapsOfJSONAreTheSameOnlyByEveryKey`,
  `TestALengthOfNeitherEndIsBrokenByAnyOtherCount`,
  `TestThePartnerOfACaseIsOfItsFormatOptionsAndBound`, `TestTheRefusalACaseAsksIsOfItsKind`,
  `TestTheSmallRulesOfAPortsRefusal`, `TestTheWordsOfARefusalAreHeldInEachForm`,
  `TestATextIsAlteredOnlyPastTheIndex`, `TestACapabilityIsKnownByEachThatNamesIt`,
  `TestTheFigureOfABoundIsOfItsOptionAndItsRow`,
  `TestARefusalInsideAnotherIsOfTheLibraryToADepth`, `TestTheToolsNoteOfNoPlantIsNoPlant`,
  `TestAWriteDeclinesOnlyForTheCauseStated`,
  `TestAWriteThatIsAFunctionTakesTheFormatOnlyWhereItsFirstParameterDoes`,
  `TestTheNotesAreOneLineOfEachKind`, `TestAConstraintInForceByARuleIsStated`,
  `TestAMemberOfATypeOfSeveralFormatsIsStatedOnce`, `TestACaseAskedInNoRangeIsListed`,
  `TestAnAnswerIsComparedByItsType`, `TestOneTypeMayBeTheRefusalOfSeveralKinds`,
  `TestAFigureOfSeveralValuesIsHeldByEach`, `TestAFigureOfTheReadmeIsReadWithItsUnit`,
  `TestTheDigitBoundOfAWriteIsHeld`, `TestARunIsJudgedByMovingItAndByTheWordsOfOtherCases`,
  `TestARunOfTheTextAWriteWouldWriteIsListed`, `TestARunOfAnOctetsCaseIsMovedInTheOctets`,
  `TestAFormatOfNoHiddenPartsIsListed`, `TestAReadWhoseReceiverTakesNoCallerIsStated`,
  `TestAFormIsNamedByItsFunction`, `TestAVariadicFunctionIsCalled`,
  `TestARefusalOfOptionsAtAStepIsStated`, `TestAWritersReasonGivenAsASyntaxRefusalIsStated`,
  `TestTheCaseOfAPlantThatNamesAFaultMayFail`, `TestACopyKeepsTheModeOfEachFile`,
  `TestEachWritePlantOfTheHubFailsTheMadeUpReaderByItsHold`, `TestARowOfNoIndexIsNoPlantOfAnIndex`,
  `TestAnEntryUnderNoOptionIsHeldToTheStandardFormat`,
  `TestAnAccessorOfFieldsIsCountedAndASetAsideNamesATest`). Each check of the suite's files and of
  its README, and each statement of the adapter, planted wrong in the made-up hub, is found
  (`TestEachFaultOfTheMadeUpSuiteIsFound`, `TestEachStatementOfTheMadeUpAdapterIsHeld`).
- **A text is read strictly**: the alphabet and the padding of RFC 4648 section 3.3, and nothing
  else. A line break, a space, a character beyond ASCII and base32 in lower case are refused,
  where the standard library's decoders and `encoding/json` take some of them, so they are never
  called to read (`TestTheStandardLibraryReadsWhatThisRefuses`).
- **The length counts code points and an index counts bytes.** Each maximal subpart of an
  ill-formed sequence is one character, in a text that is no UTF-8, and the length is judged before
  any character (`TestLengthCountsCodePointsAndAnIndexCountsBytes`, `TestBytesThatAreNoUTF8`,
  `TestTheSecondReadingCountsCodePointsAsTheLibraryDoes`). An index and a count past a character
  beyond U+FFFF and a part that is no UTF-8 are exact in every form, and a caller's refusal is
  handed them (`TestAnIndexAndACountPastACharacterBeyondUFFFFAndOctetsThatAreNoUTF8`). A limit
  counts code points and not bytes, at the limit and either side, for a character of each width
  and each subpart (`TestALimitCountsCodePointsAndNotBytes`). A byte that follows whole quanta of
  base64 is a character of the next quantum and not the end of the text
  (`TestAByteAfterWholeQuantaIsNotTheEnd`).
- **The default is 16 MiB of octets and the upper bound 128 MiB**, for each encoding, and one octet
  more is refused; a `Length` with no `MaxLength` admits up to 128 MiB, past which a text is refused
  for the `MaxLength`. Each size the hub's `docs/adding-a-port.md` states is read and written, or
  refused with its constraint, its count and its bound, in each format, through every read and
  write (`TestTheSizesTheHubStates`). A `Length` needs no `MaxLength`
  (`TestALengthNeedsNoMaxLength`).
- **`AllowMissingPadding` reads a base64 or base64url text whose last quantum is short of its
  padding, and only that**, by the hub's table, in every form, and is refused for base32 and base16
  (`TestMissingPadding`, `TestOptions`, `TestTheSuitePasses`); a second reading of the hub's rules
  holds it (`TestMissingPaddingAgainstASecondReading`, `FuzzParse`).
- **The options are judged first, from the code points the text holds**, and a text that they admit
  whatever it holds is not read for them (`TestJudgeTextAnswersWhatTheExactCountDoes`,
  `TestTheCountOfEachSizeAndPadding`). A text that they
  refuse is refused for that, whatever else is wrong with it (`TestTheSuitePasses`).
- **The option named is the first of `MinLength`, `MaxLength` and `Length` that the number breaks**
  (`TestWhichOptionRefuses`). A `*ConstraintError` holds that option's figure as `Bound`, and a
  refusal of a read is a `ParserError` (`TestBoundAndParserError`). Its `Count` is the octets the
  text's code points say it holds, of a read in every form and of `AppendString`, and of `Append`
  the octets' number (`TestALengthRefusalHoldsItsCountAndBound`).
- **Options that admit nothing make no format**, each message compared whole, each rule broken
  alone (`TestOptions`). The `*Format` beside the error is nil, and the zero `Format` panics in each
  of its methods (`TestOptions`, `TestZeroValues`). A format keeps none of the caller's pointers
  (`TestNothingOfTheCallerIsKept`), and its accessors make it again
  (`TestTheAccessorsMakeTheFormatAgain`). A read of octets keeps nothing of the array, and a write
  changes nothing of its destination below its length (`TestAReadKeepsNothingOfTheArray`). What a
  caller hands is not trusted: no octets, a nil array, a text that is no UTF-8 and an error made
  by a struct literal each answer as the read or the write does, and none panics. A refusal that
  is a nil pointer is the caller's, and is called as Go calls a method of one; a panic in it is
  the caller's (`TestWhatACallerHandsIsNotTrusted`).
- **A format is safe for concurrent use**: goroutines that share one, of a caller's refusals among
  them, answer what one alone does, and the race detector, a step of CI on each Go, finds nothing;
  two formats of the same options are two pointers (`TestAFormatIsSafeForConcurrentUse`).
- **The checks do no refusal's work**: `Valid`, `ValidRange`, `ValidBytes`, `Writable` and
  `WritableString` answer true exactly where the read or the write answers, over generated texts,
  octets and options, and allocate nothing
  (`TestTheChecksAnswerExactlyWhereTheReadsAndWritesDo`).
- **A caller's refusal is handed what the shape says**: a read's the very string and its range, an
  index from the text's start, a write's the text and never the octets, a write's length no text
  (`TestACallersRefusalIsHandedWhatItSays`, `TestARefusalIsHandedTheVeryText`). It is called only
  where a read or a write refuses (`TestTheQuietReadsCallNoRefusal`), and a nil error from it
  panics (`TestARefusalThatAnswersNilPanics`).
- **The write rule**: what a format writes its read reads back as the same octets, a write is held
  to the lengths as a read is, and a text is written where it is read and refused alike; a refused
  write leaves the destination as it was (`TestTheWriteRule`, `TestAWritesRefusalIsTheReads`).
- **A read into the caller's array writes nothing of a text refused, and panics before writing for
  an array too short** (`TestAReadIntoTheCallersArray`). `Count` answers the octets of every text
  read (`TestCount`). A range out of the text panics with the library's message before any octet
  is read, and a range of octets past `len` and within `cap` among it
  (`TestARangeOutOfTheTextPanics`, `TestARangePastTheLengthOfAnArrayPanics`).
- **One read and one write of each shape**, so that a caller binds by signature
  (`tie/tie_test.go`).
- **A text that the options admit is not read for them, beyond its length and its last six bytes**,
  whatever the encoding: a text of n bytes holds n/4 code points at least and n at most. A text that
  one refuses is counted once, for the number the refusal states, and so is one near a limit. The
  test maps memory that faults, leaves the last 7 bytes of the text readable, and judges texts that
  the limits admit, so a scan before the judgement or any read of the text there is a failed test
  and no crash, and one a limit's one octet from refusing must fault
  (`TestNoTextThatTheLimitsAdmitIsReadForThem`, `TestTheGuardedTextFaultsWhereItIsRead`). `Valid`
  judges the limits from the size alone, since a text it accepts is ASCII, and reads nothing of a
  text that a limit refuses or whose size is no whole number of quanta
  (`TestNoTextThatTheOptionsRefuseIsReadByValid`). It is
  built for darwin and linux, and holds `unsafe`, which no other file may.
- **A refusal holds nothing of the text**: no run of three bytes of the text is in its message, in
  any way it is formatted, in any encoding, of any reason or option, and it has no cause
  (`TestARefusalHoldsNothingOfTheText`). A `ReasonLength` message states the text's length in code
  points, from an unexported field that only `Error` reads, and no exported field holds it
  (`TestALengthRefusalStatesItsLengthInCodePoints`).
- **The count of the greatest 32-bit size is the same on every machine**
  (`TestTheCountOfTheGreatestSize`).
- **A refusal allocates its error alone, over a text of any length**: the text is scanned whole
  before the octets are made (`TestARefusalOverALongTextAllocatesItsErrorAlone`). **`Valid`,
  `Writable`, `Count`, `ParseString`, `ParseInto` and a parse of the empty text allocate
  nothing**, and a parse of any other makes the octets once (`TestNoReadAllocatesWhereItNeedNot`).
  A check, a count and a read into an array of a text held as bytes allocate nothing
  (`TestValidOfShortBytesAllocatesNothing`). **A write allocates the text once, at every size, and
  nothing for no octets or into a destination that has room**, and is the host's text for every
  length to 5,000 (`TestAppendAllocatesTheTextAlone`, `TestTextIsTheHostsForEveryLength`).
- **The octets are exactly their number and are the caller's**: no capacity beyond them, nothing
  shared with another read, `nil` beside a refusal and empty, not `nil`, for the empty text
  (`TestTheOctetsAreAnExactCopy`, `TestTheEmptyTextIsNoOctets`, `TestTheSuitePasses`).
- **The read is held to a second reading**, apart from the library: regular expressions of the
  form and of how far a text can be read, and the octets worked out as a string of bits. Random
  texts and options, every short text over a small alphabet, the text that the library writes read
  back, and `FuzzParse` ask both (`TestRandomTextsAgainstASecondReading`,
  `TestEveryShortTextAgainstASecondReading`, `TestRandomOptionsAgainstASecondReading`,
  `TestWrittenTextReadsBackAndIsTheStandardLibrarys`).
- **The text written is RFC 4648's**, padded, base32 in upper case and base16 in lower, and the
  caller's octets are not changed (`TestWriting`, `TestNothingOfTheCallerIsKept`).
- **A message is compared whole**, and quotes none of the text (`TestMessages`). **No error holds
  the text** (`TestErrorsHoldNoText`). A refusal is the `*SyntaxError` or the `*ConstraintError`
  itself, never wrapped (`TestErrorsAreFoundByType`).
- **An encoding is named as the suite names it** (`TestEncodingNames`).
- **`Encodings()` is a new slice each time** (`TestEncodings`). **A `Format` cannot be compared
  with `==`** (`TestWhatCannotBeCompared`).
- **The public surface is what `docs/surface.md` lists, and each name is documented**
  (`TestThePublicSurface`), by kind as well: the types are their own, an error is a pointer's, and
  the fields are exact, none embedded (`TestTheKindOfEachName`). The names of a reason and of a
  constraint are the suite's (`TestTheNamesAreTheSuites`). **The one dependency is
  `ltr8.io/unicode-units` 1.0.1** and no other (`TestNoDependency`).
- **The README's examples are the example tests** (`TestReadmeExamplesAreRun`).
- **No literal control character, and no prose line past 100 columns**
  (`TestNoLiteralControlCharacters`, `TestLinesAreWithin100Columns`).
