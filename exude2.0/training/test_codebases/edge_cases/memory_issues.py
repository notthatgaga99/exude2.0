"""
Edge Case: Memory leaks and resource exhaustion
"""
import os

class MemoryLeakExample:
    """Example with potential memory issues"""
    
    def __init__(self):
        self.data = []
        self.file_handles = []
    
    def process_large_data(self, size):
        """VULN: Potential memory exhaustion"""
        # Load all data into memory
        large_data = [0] * size  # Could exhaust memory
        self.data.extend(large_data)
        return large_data
    
    def open_files(self, count):
        """VULN: File handle leak"""
        for i in range(count):
            # Never closed - file handle leak
            f = open(f"/tmp/file_{i}.txt", 'w')
            self.file_handles.append(f)
        # VULN: Files never closed
    
    def process_stream(self, stream):
        """VULN: No size limit on stream processing"""
        data = stream.read()  # Could read entire file into memory
        return data
