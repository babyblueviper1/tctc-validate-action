"""HTTP wrapper: POST /validate_action, matching kofujimura/tctc-mcp#1's frozen v1 schema
verbatim. Run with: uvicorn server:app --port 8090

An MCP-tool wrapper is a natural next step (tctc-mcp itself is an MCP server) but out of scope
for this reference -- the HTTP contract is what the spec actually defines.
"""
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from validate_action import validate_action

app = FastAPI(title="validate_action reference (invinoveritas / review)")


@app.post("/validate_action")
async def validate_action_endpoint(request: Request):
    body = await request.json()
    try:
        result = validate_action(body)
    except KeyError as e:
        return JSONResponse(status_code=400, content={"error": f"missing required field: {e}"})
    return JSONResponse(content=result)


@app.get("/healthz")
async def healthz():
    return {"ok": True}
