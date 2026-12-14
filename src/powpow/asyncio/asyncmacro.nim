# `{.async.}` / `await` transform for asyncio.
#
# Same iterator + yield state-machine strategy as `std/asyncmacro`, but
# driving `asyncio/futures.Future` instead of `std/asyncfutures.Future`.
# The driver callback reschedules through `callSoon`, which `asyncio/loop`
# wires to the loop's `postToLoop`, so continuations run on the event loop.

import std/[macros, strutils]
import ./futures
export futures

type
  Context = ref object
    inTry: int
    hasRet: bool

proc newCallWithLineInfo(fromNode: NimNode; theProc: NimNode,
    args: varargs[NimNode]): NimNode =
  result = newCall(theProc, args)
  result.copyLineInfo(fromNode)

type
  ClosureIt[T] = iterator(f: Future[T]): owned(FutureBase)

template createCb(futTyp, strName, identName, futureVarCompletions: untyped) =
  bind finished
  {.push stackTrace: off.}
  proc identName(fut: Future[futTyp], it: ClosureIt[futTyp]) {.effectsOf: it.} =
    try:
      # Stale-continuation guard: the future may have been settled externally
      # after this continuation was registered (complete/fail/cancel by user
      # code, withTimeout/race cancelling a loser). Re-entering the iterator
      # then would run stale code and either double-complete (FutureError) or
      # leak an exception into an unrelated waitFor. A settled future's
      # remaining body is moot — drop the continuation.
      if fut.finished:
        return
      if not it.finished:
        var next = it(fut)
        while (not next.isNil) and next.finished:
          next = it(fut)
          if it.finished:
            break
        if next == nil:
          if not fut.finished:
            let msg = "Async procedure ($1) yielded `nil`, are you await'ing a `nil` Future?"
            raise newException(AssertionDefect, msg % strName)
        else:
          {.gcsafe.}:
            next.addCallback(cast[proc() {.closure, gcsafe.}](proc =
              identName(fut, it)))
    except Exception:
      futureVarCompletions
      if fut.finished:
        raise
      else:
        fut.fail(getCurrentException())
  {.pop.}

proc createFutureVarCompletions(futureVarIdents: seq[NimNode],
    fromNode: NimNode): NimNode =
  result = newNimNode(nnkStmtList, fromNode)
  for ident in futureVarIdents:
    result.add newIfStmt(
      (
        newCall(newIdentNode("not"),
                newDotExpr(ident, newIdentNode("finished"))),
        newCallWithLineInfo(fromNode, newIdentNode("complete"), ident)
      )
    )

proc processBody(ctx: Context; node, needsCompletionSym,
    retFutParamSym: NimNode, futureVarIdents: seq[NimNode]): NimNode =
  result = node
  case node.kind
  of nnkReturnStmt:
    result = newNimNode(nnkStmtList, node)
    result.add createFutureVarCompletions(futureVarIdents, node)
    ctx.hasRet = true
    if node[0].kind == nnkEmpty:
      if ctx.inTry == 0:
        result.add newCallWithLineInfo(node, newIdentNode("complete"),
          retFutParamSym, newIdentNode("result"))
      else:
        result.add newAssignment(needsCompletionSym, newLit(true))
    else:
      let x = processBody(ctx, node[0], needsCompletionSym, retFutParamSym,
        futureVarIdents)
      if x.kind == nnkYieldStmt: result.add x
      elif ctx.inTry == 0:
        result.add newCallWithLineInfo(node, newIdentNode("complete"),
          retFutParamSym, x)
      else:
        result.add newAssignment(newIdentNode("result"), x)
        result.add newAssignment(needsCompletionSym, newLit(true))
    result.add newNimNode(nnkReturnStmt, node).add(newNilLit())
    return
  of RoutineNodes - {nnkTemplateDef}:
    return
  of nnkTryStmt:
    if result[^1].kind == nnkFinally:
      inc ctx.inTry
      result[0] = processBody(ctx, result[0], needsCompletionSym,
        retFutParamSym, futureVarIdents)
      dec ctx.inTry
      for i in 1 ..< result.len:
        result[i] = processBody(ctx, result[i], needsCompletionSym,
          retFutParamSym, futureVarIdents)
      if ctx.inTry == 0 and ctx.hasRet:
        let finallyNode = copyNimNode(result[^1])
        let stmtNode = newNimNode(nnkStmtList)
        for child in result[^1]:
          stmtNode.add child
        stmtNode.add newIfStmt(
          (needsCompletionSym,
            newCallWithLineInfo(node, newIdentNode("complete"), retFutParamSym,
            newIdentNode("result"))))
        finallyNode.add stmtNode
        result[^1] = finallyNode
    else:
      for i in 0 ..< result.len:
        result[i] = processBody(ctx, result[i], needsCompletionSym,
          retFutParamSym, futureVarIdents)
  else:
    for i in 0 ..< result.len:
      result[i] = processBody(ctx, result[i], needsCompletionSym,
        retFutParamSym, futureVarIdents)

proc getName(node: NimNode): string =
  case node.kind
  of nnkPostfix:
    return node[1].strVal
  of nnkIdent, nnkSym:
    return node.strVal
  of nnkEmpty:
    return "anonymous"
  else:
    error("Unknown name.", node)

proc getFutureVarIdents(params: NimNode): seq[NimNode] =
  result = @[]
  for i in 1 ..< len(params):
    expectKind(params[i], nnkIdentDefs)
    if params[i][1].kind == nnkBracketExpr and
        params[i][1][0].eqIdent(FutureVar.astToStr):
      result.add(params[i][0])

proc isInvalidReturnType(typeName: string): bool =
  return typeName notin ["Future"]

proc verifyReturnType(typeName: string, node: NimNode = nil) =
  if typeName.isInvalidReturnType:
    error("Expected return type of 'Future' got '$1'" % typeName, node)

template await*(f: typed): untyped {.used.} =
  static:
    error "await expects Future[T], got " & $typeof(f)

template await*[T](f: Future[T]): auto {.used.} =
  when not defined(nimHasTemplateRedefinitionPragma):
    {.pragma: redefine.}
  template yieldFuture {.redefine.} = yield FutureBase()
  when compiles(yieldFuture):
    var internalTmpFuture: FutureBase = f
    yield internalTmpFuture
    {.line: instantiationInfo(fullPaths = true).}:
      (cast[typeof(f)](internalTmpFuture)).read()
  else:
    macro errorAsync(futureError: Future[T]) =
      error(
        "Can only 'await' inside a proc marked as 'async'. Use " &
        "'waitFor' when calling an 'async' proc in a non-async scope instead",
        futureError)
    errorAsync(f)

proc asyncSingleProc(prc: NimNode): NimNode =
  if prc.kind == nnkProcTy:
    result = prc
    if prc[0][0].kind == nnkEmpty:
      result[0][0] = quote do: Future[void]
    return result

  if prc.kind in RoutineNodes and prc.name.kind != nnkEmpty:
    prc.addPragma(nnkExprColonExpr.newTree(ident"stackTrace", ident"off"))

  if prc.kind notin {nnkProcDef, nnkLambda, nnkMethodDef, nnkDo}:
    error("Cannot transform this node kind into an async proc." &
          " proc/method definition or lambda node expected.", prc)

  if prc[4].kind != nnkEmpty:
    for prag in prc[4]:
      if prag.eqIdent("discardable"):
        error("Cannot make async proc discardable. Futures have to be " &
          "checked with `asyncCheck` instead of discarded", prag)

  let prcName = prc.name.getName

  var returnType = prc.params[0]
  var baseType: NimNode
  if returnType.kind in nnkCallKinds and returnType[0].eqIdent("owned") and
      returnType.len == 2:
    returnType = returnType[1]
  if returnType.kind == nnkBracketExpr:
    let fut = repr(returnType[0])
    verifyReturnType(fut, returnType[0])
    baseType = returnType[1]
  elif returnType.kind in nnkCallKinds and returnType[0].eqIdent("[]"):
    let fut = repr(returnType[1])
    verifyReturnType(fut, returnType[0])
    baseType = returnType[2]
  elif returnType.kind == nnkEmpty:
    baseType = returnType
  else:
    baseType = nil
    verifyReturnType(repr(returnType), returnType)

  let futureVarIdents = getFutureVarIdents(prc.params)
  var outerProcBody = newNimNode(nnkStmtList, prc.body)
  let body2 = extractDocCommentsAndRunnables(prc.body)

  var subRetType =
    if returnType.kind == nnkEmpty: newIdentNode("void")
    else: baseType
  let retFutParamSym = genSym(nskParam, "retFutParamSym")

  var iteratorNameSym = genSym(nskIterator, $prcName & " (Async)")
  var needsCompletionSym = genSym(nskVar, "needsCompletion")
  var ctx = Context()
  var procBody = processBody(ctx, prc.body, needsCompletionSym,
    retFutParamSym, futureVarIdents)
  if procBody.kind != nnkEmpty:
    let blockStmt = newStmtList(newTree(nnkBlockStmt, newEmptyNode(), procBody))
    procBody = newStmtList()
    let resultIdent = ident"result"
    procBody.add quote do:
      when typeof(`blockStmt`) is void:
        `blockStmt`
      else:
        `resultIdent` = `blockStmt`
    procBody.add(createFutureVarCompletions(futureVarIdents, nil))
    procBody.insert(0): quote do:
      {.push warning[resultshadowed]: off.}
      when `subRetType` isnot void:
        var `resultIdent`: `subRetType` = default(`subRetType`)
      else:
        var `resultIdent`: Future[void] = nil
      {.pop.}
      var `needsCompletionSym` = false
    procBody.add quote do:
      complete(`retFutParamSym`, `resultIdent`)

    var retFutureTyp = newNimNode(nnkBracketExpr, prc).add(
      newIdentNode("Future")).add(subRetType)
    var retFutureParam = newNimNode(nnkIdentDefs, prc).add(
      retFutParamSym).add(retFutureTyp).add(newEmptyNode())
    var closureIterator = newProc(iteratorNameSym,
      [quote do: owned(FutureBase), retFutureParam],
      procBody, nnkIteratorDef)
    closureIterator.pragma = newNimNode(nnkPragma, lineInfoFrom = prc.body)
    closureIterator.addPragma(newIdentNode("closure"))
    if prc.pragma.findChild(it.kind in {nnkSym, nnkIdent} and
        $it == "gcsafe") != nil:
      closureIterator.addPragma(newIdentNode("gcsafe"))
    outerProcBody.add(closureIterator)

    var cbName = genSym(nskProc, prcName & NimAsyncContinueSuffix)
    var procCb = getAst createCb(
      subRetType,
      newStrLitNode(prcName),
      cbName,
      createFutureVarCompletions(futureVarIdents, nil)
    )
    outerProcBody.add procCb

    let retFutureSym = genSym(nskVar, "retFuture")
    outerProcBody.add(
      newVarStmt(retFutureSym,
        newCall(
          newNimNode(nnkBracketExpr, prc.body).add(
            newIdentNode("newFuture"),
            subRetType),
        newLit(prcName))))
    outerProcBody.add newCall(cbName, retFutureSym, iteratorNameSym)
    outerProcBody.add newNimNode(nnkReturnStmt, prc.body[^1]).add(retFutureSym)

  result = prc
  if returnType.kind == nnkEmpty:
    result.params[0] = quote do: owned(Future[void])
  if procBody.kind != nnkEmpty:
    body2.add quote do:
      `outerProcBody`
    result.body = body2

macro async*(prc: untyped): untyped =
  ## Mark a proc as async. It must return `Future[T]`; `await` may be used inside.
  if prc.kind == nnkStmtList:
    result = newStmtList()
    for oneProc in prc:
      result.add asyncSingleProc(oneProc)
  else:
    result = asyncSingleProc(prc)
  when defined(nimDumpAsync):
    echo repr result
