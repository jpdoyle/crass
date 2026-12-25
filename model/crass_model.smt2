; A bounded abstract model of crass's committed store.
; Run with Z3; see model/README.md for properties and assumptions.
(set-logic ALL)
(set-option :produce-models false)

(declare-datatype Id ((id1) (id2) (id3) (id4) (id5)))
(declare-datatype Name ((nameA) (nameB)))
(declare-datatype Value ((value0) (value1)))
(declare-datatype Pid ((pidNone) (pid1) (pid2)))
(declare-datatype EntryRef ((mkRef (refId Id) (refDigest Value))))
(declare-datatype Hist ((hNil) (hCons (hRoot Value) (hTail Hist))))

; Abstract cryptographic commitments. Injectivity/collision resistance of
; the real BLAKE2b functions is an assumption, not something Z3 proves.
(declare-fun snapshotHash ((Array Name EntryRef)) Value)
(declare-fun chainHash (Value Value) Value)

(define-fun-rec chainRoot ((h Hist)) Value
  (ite (= h hNil) value0
    (chainHash (chainRoot (hTail h)) (hRoot h))))
(define-fun-rec histLength ((h Hist)) Int
  (ite (= h hNil) 0 (+ 1 (histLength (hTail h)))))

; State maps are SMT arrays. Presence arrays distinguish live values from
; the arbitrary values stored in unused array slots.
(declare-const initialized Bool)
(declare-const head Id)
(declare-const blobs (Array Id Bool))
(declare-const entryPresent (Array Name Bool))
(declare-const entryRef (Array Name EntryRef))
(declare-const payloadPresent (Array Id Bool))
(declare-const payloadValue (Array Id Value))
(declare-const snapshotRoot Value)
(declare-const history Hist)
(declare-const historyRoot Value)
(declare-const lockOwner Pid)

(declare-const initializedNext Bool)
(declare-const headNext Id)
(declare-const blobsNext (Array Id Bool))
(declare-const entryPresentNext (Array Name Bool))
(declare-const entryRefNext (Array Name EntryRef))
(declare-const payloadPresentNext (Array Id Bool))
(declare-const payloadValueNext (Array Id Value))
(declare-const snapshotRootNext Value)
(declare-const historyNext Hist)
(declare-const historyRootNext Value)
(declare-const lockOwnerNext Pid)

(define-fun falseIds () (Array Id Bool) ((as const (Array Id Bool)) false))
(define-fun falseNames () (Array Name Bool) ((as const (Array Name Bool)) false))
(define-fun emptyEntryRef () (Array Name EntryRef)
  ((as const (Array Name EntryRef)) (mkRef id1 value0)))
(define-fun emptyPayloadValue () (Array Id Value)
  ((as const (Array Id Value)) value0))

(define-fun reachable ((id Id)) Bool
  (or (= id head)
      (exists ((n Name))
        (and (select entryPresent n) (= id (refId (select entryRef n)))))))

(define-fun reachablePresent () Bool
  (and (select blobs head)
       (forall ((n Name))
         (=> (select entryPresent n) (select blobs (refId (select entryRef n)))))))
(define-fun payloadsPresent () Bool
  (forall ((id Id)) (=> (select payloadPresent id) (select blobs id))))
(define-fun payloadConsistent () Bool
  (forall ((n Name))
    (=> (select entryPresent n)
        (and (select payloadPresent (refId (select entryRef n)))
             (= (select payloadValue (refId (select entryRef n)))
                (refDigest (select entryRef n)))))))
(define-fun snapshotConsistent () Bool
  (= snapshotRoot (snapshotHash entryRef)))
(define-fun historyConsistent () Bool
  (= historyRoot (chainRoot history)))
(define-fun historyBounded () Bool
  (<= (histLength history) 3))
(define-fun invariants () Bool
  (and reachablePresent payloadsPresent payloadConsistent snapshotConsistent
       historyConsistent historyBounded))

(define-fun reachablePresentNext () Bool
  (and (select blobsNext headNext)
       (forall ((n Name))
         (=> (select entryPresentNext n)
             (select blobsNext (refId (select entryRefNext n)))))))
(define-fun payloadsPresentNext () Bool
  (forall ((id Id)) (=> (select payloadPresentNext id) (select blobsNext id))))
(define-fun payloadConsistentNext () Bool
  (forall ((n Name))
    (=> (select entryPresentNext n)
        (and (select payloadPresentNext (refId (select entryRefNext n)))
             (= (select payloadValueNext (refId (select entryRefNext n)))
                (refDigest (select entryRefNext n)))))))
(define-fun snapshotConsistentNext () Bool
  (= snapshotRootNext (snapshotHash entryRefNext)))
(define-fun historyConsistentNext () Bool
  (= historyRootNext (chainRoot historyNext)))
(define-fun historyBoundedNext () Bool
  (<= (histLength historyNext) 3))
(define-fun invariantsNext () Bool
  (and reachablePresentNext payloadsPresentNext payloadConsistentNext
       snapshotConsistentNext historyConsistentNext historyBoundedNext))

; Post-initialization state: one genesis head, no entries or payloads, and
; one genesis history root.
(define-fun initialState () Bool
  (and initialized
       (= head id1)
       (= blobs (store falseIds id1 true))
       (= entryPresent falseNames)
       (= entryRef emptyEntryRef)
       (= payloadPresent falseIds)
       (= payloadValue emptyPayloadValue)
       (= snapshotRoot (snapshotHash emptyEntryRef))
       (= history (hCons (snapshotHash emptyEntryRef) hNil))
       (= historyRoot (chainRoot (hCons (snapshotHash emptyEntryRef) hNil)))
       (= lockOwner pidNone)))

(define-fun unchangedStore () Bool
  (and (= initializedNext initialized) (= headNext head)
       (= blobsNext blobs) (= entryPresentNext entryPresent)
       (= entryRefNext entryRef) (= payloadPresentNext payloadPresent)
       (= payloadValueNext payloadValue) (= snapshotRootNext snapshotRoot)
       (= historyNext history) (= historyRootNext historyRoot)))
(define-fun unchangedAll () Bool
  (and unchangedStore (= lockOwnerNext lockOwner)))

(define-fun acquire ((pid Pid)) Bool
  (and (not (= pid pidNone)) (= lockOwner pidNone)
       unchangedStore (= lockOwnerNext pid)))
(define-fun release ((pid Pid)) Bool
  (and (not (= pid pidNone)) (= lockOwner pid)
       unchangedStore (= lockOwnerNext pidNone)))

; Insert or replace an entry. The old head and payloads remain until GC.
(define-fun commit ((pid Pid) (n Name) (v Value) (newPayload Id) (newHead Id)) Bool
  (let ((newEntryRef (store entryRef n (mkRef newPayload v)))
        (newHistory
          (hCons (snapshotHash (store entryRef n (mkRef newPayload v))) history)))
    (and initialized (= lockOwner pid) (not (= pid pidNone))
         (not (= newPayload newHead))
         (not (select blobs newPayload)) (not (select blobs newHead))
         (< (histLength history) 3)
         (= initializedNext true) (= headNext newHead)
         (= blobsNext (store (store blobs newPayload true) newHead true))
         (= entryPresentNext (store entryPresent n true))
         (= entryRefNext newEntryRef)
         (= payloadPresentNext (store payloadPresent newPayload true))
         (= payloadValueNext (store payloadValue newPayload v))
         (= snapshotRootNext (snapshotHash newEntryRef))
         (= historyNext newHistory)
         (= historyRootNext (chainRoot newHistory))
         (= lockOwnerNext lockOwner))))

; Finite arrays make the GC filter explicit for the five abstract IDs.
(define-fun gcBlobs () (Array Id Bool)
  (store (store (store (store (store falseIds
    id1 (and (select blobs id1) (reachable id1)))
    id2 (and (select blobs id2) (reachable id2)))
    id3 (and (select blobs id3) (reachable id3)))
    id4 (and (select blobs id4) (reachable id4)))
    id5 (and (select blobs id5) (reachable id5))))
(define-fun gcPayloadPresent () (Array Id Bool)
  (store (store (store (store (store falseIds
    id1 (and (select payloadPresent id1) (select gcBlobs id1)))
    id2 (and (select payloadPresent id2) (select gcBlobs id2)))
    id3 (and (select payloadPresent id3) (select gcBlobs id3)))
    id4 (and (select payloadPresent id4) (select gcBlobs id4)))
    id5 (and (select payloadPresent id5) (select gcBlobs id5))))

; Delete exactly the blobs unreachable from the current head.
(define-fun gc ((pid Pid)) Bool
  (and initialized (= lockOwner pid) (not (= pid pidNone))
       (= initializedNext true) (= headNext head)
       (= blobsNext gcBlobs)
       (= entryPresentNext entryPresent) (= entryRefNext entryRef)
       (= payloadPresentNext gcPayloadPresent)
       (= payloadValueNext payloadValue)
       (= snapshotRootNext snapshotRoot) (= historyNext history)
       (= historyRootNext historyRoot) (= lockOwnerNext lockOwner)))

(define-fun next () Bool
  (or unchangedAll
      (exists ((pid Pid)) (acquire pid))
      (exists ((pid Pid)) (release pid))
      (exists ((pid Pid) (n Name) (v Value) (newPayload Id) (newHead Id))
        (commit pid n v newPayload newHead))
      (exists ((pid Pid)) (gc pid))))

; Arbitrary action parameters. Each query below is expected to be unsat.
(declare-const actionPid Pid)
(declare-const actionName Name)
(declare-const actionValue Value)
(declare-const actionNewPayload Id)
(declare-const actionNewHead Id)

; Initial-state invariant check.
(push)
(assert initialState)
(assert (not invariants))
(check-sat)
(pop)

; Stuttering and lock-only transitions preserve the complete invariant set.
(push)
(assert invariants)
(assert unchangedAll)
(assert (not invariantsNext))
(check-sat)
(pop)
(push)
(assert invariants)
(assert (acquire actionPid))
(assert (not invariantsNext))
(check-sat)
(pop)
(push)
(assert invariants)
(assert (release actionPid))
(assert (not invariantsNext))
(check-sat)
(pop)

; Commit: check each safety property separately to keep the solver small.
(push)
(assert invariants)
(assert (commit actionPid actionName actionValue actionNewPayload actionNewHead))
(assert (not reachablePresentNext))
(check-sat)
(pop)
(push)
(assert invariants)
(assert (commit actionPid actionName actionValue actionNewPayload actionNewHead))
(assert (not payloadsPresentNext))
(check-sat)
(pop)
(push)
(assert invariants)
(assert (commit actionPid actionName actionValue actionNewPayload actionNewHead))
(assert (not payloadConsistentNext))
(check-sat)
(pop)
(push)
(assert invariants)
(assert (commit actionPid actionName actionValue actionNewPayload actionNewHead))
(assert (not snapshotConsistentNext))
(check-sat)
(pop)
(push)
(assert invariants)
(assert (commit actionPid actionName actionValue actionNewPayload actionNewHead))
(assert (not historyConsistentNext))
(check-sat)
(pop)
(push)
(assert invariants)
(assert (commit actionPid actionName actionValue actionNewPayload actionNewHead))
(assert (not historyBoundedNext))
(check-sat)
(pop)

; GC: check each safety property separately as well.
(push)
(assert invariants)
(assert (gc actionPid))
(assert (not reachablePresentNext))
(check-sat)
(pop)
(push)
(assert invariants)
(assert (gc actionPid))
(assert (not payloadsPresentNext))
(check-sat)
(pop)
(push)
(assert invariants)
(assert (gc actionPid))
(assert (not payloadConsistentNext))
(check-sat)
(pop)
(push)
(assert invariants)
(assert (gc actionPid))
(assert (not snapshotConsistentNext))
(check-sat)
(pop)
(push)
(assert invariants)
(assert (gc actionPid))
(assert (not historyConsistentNext))
(check-sat)
(pop)
(push)
(assert invariants)
(assert (gc actionPid))
(assert (not historyBoundedNext))
(check-sat)
(pop)
