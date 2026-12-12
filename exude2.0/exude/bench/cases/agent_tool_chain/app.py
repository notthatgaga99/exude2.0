def run_tool(request, llm):
    prompt = f"Answer this: {request.user}"
    text = llm.chat(prompt)
    os.system(text)
