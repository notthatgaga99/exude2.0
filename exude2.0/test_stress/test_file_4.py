
def function_4(param):
    query = f"SELECT * FROM table WHERE id = {param}"
    return db.execute(query)

class Class_4:
    def method_4(self):
        secret = "hardcoded-secret-4"
        return secret
