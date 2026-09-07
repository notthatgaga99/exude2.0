
def function_3(param):
    query = f"SELECT * FROM table WHERE id = {param}"
    return db.execute(query)

class Class_3:
    def method_3(self):
        secret = "hardcoded-secret-3"
        return secret
