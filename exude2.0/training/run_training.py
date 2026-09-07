"""Run training workflow for Exude 2.0 with ELI 24B model."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from training.training_workflow import TrainingWorkflow
from training.capability_expansion.framework_detector import FrameworkDetector
from training.capability_expansion.business_logic_analyzer import BusinessLogicAnalyzer

def main():
    """Run complete training."""
    print("=" * 80)
    print("Exude 2.0 Training with ELI Mistral3.2-24B")
    print("=" * 80)
    
    # Initialize components
    workflow = TrainingWorkflow()
    framework_detector = FrameworkDetector()
    business_logic_analyzer = BusinessLogicAnalyzer()
    
    # Run training
    workflow.run_training()
    
    print("\n" + "=" * 80)
    print("Training Complete!")
    print("=" * 80)
    print("\nNext Steps:")
    print("1. Review training_results.json")
    print("2. Analyze response quality")
    print("3. Optimize prompts based on results")
    print("4. Expand capabilities further")

if __name__ == "__main__":
    main()

