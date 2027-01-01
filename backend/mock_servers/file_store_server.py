from fastapi import FastAPI
from pydantic import BaseModel
from app.mock_tools.file_store import read_file_store, write_file_store

app = FastAPI(title="ToolGate Mock File Store Server")

class FileRequest(BaseModel):
    resource: str

class FileWriteRequest(BaseModel):
    resource: str
    content: str

@app.get("/health")
def health():
    return {"status": "healthy", "service": "file_store"}

@app.post("/read")
def read(request: FileRequest):
    return read_file_store(request.resource)

@app.post("/write")
def write(request: FileWriteRequest):
    return write_file_store(
        request.resource,
        request.content
    )
