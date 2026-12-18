"""After installing the package, run python examples/demo.py."""

from aarts_engine import Engine
from aarts_engine.host import ToolGate

# This dictionary stands in for a capability owned by the host application.
documents = {"guide.md": "Book an appointment in the support portal."}

with Engine() as engine, ToolGate(engine.channel(), "docs-app") as gate:
    for path in ("guide.md", ".env"):
        try:
            checked = gate.check("turn-1", "file_read", {"path": path}, [
                {"type": "file_path", "value": path, "source_field": "tool_input.path"}
            ])
            data = documents[checked["tool_input"]["path"]]
            print(gate.result(checked, data))
        except PermissionError:
            print("Request withheld by the host.")
