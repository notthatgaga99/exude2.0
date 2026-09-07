"""
Edge Case: Race conditions and concurrency issues
"""
import threading
import time

class RaceConditionExample:
    """Example with race condition vulnerability"""
    
    def __init__(self):
        self.counter = 0
        self.lock = threading.Lock()
    
    def increment_unsafe(self):
        """VULN: Race condition - not thread-safe"""
        self.counter += 1  # Not atomic
    
    def increment_safe(self):
        """Safe version with lock"""
        with self.lock:
            self.counter += 1
    
    def check_and_act(self, value):
        """VULN: Time-of-check to time-of-use (TOCTOU)"""
        if self.counter > value:  # Check
            time.sleep(0.1)  # Simulate delay
            return self.counter  # Use - value might have changed
        return None
