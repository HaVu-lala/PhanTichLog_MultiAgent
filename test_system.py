#!/usr/bin/env python3
"""Test script to run crewai_juice_shop_final directly with existing logs"""

from src.crewai_juice_shop_final import JuiceShopSecurityCrew
import json
from pathlib import Path

def main():
    log_file = "data/generated_logs/juice_shop_access.log"
    
    # Verify log file exists
    if not Path(log_file).exists():
        print(f"[ERROR] Log file not found: {log_file}")
        return
    
    print(f"[*] Testing with log file: {log_file}")
    
    # Create crew and run analysis
    crew = JuiceShopSecurityCrew(log_file=log_file)
    result = crew.run()
    
    print("\n[RESULT] Analysis Output:")
    print(json.dumps(result, indent=2))
    
    # Check if output files were generated
    output_files = [
        "data/crewai_incident_response/block_list.txt",
        "data/crewai_incident_response/remediation.md",
        "data/crewai_incident_response/incident_report.json"
    ]
    
    print("\n[FILES] Generated Output Files:")
    for f in output_files:
        if Path(f).exists():
            print(f"  [OK] {f}")
        else:
            print(f"  [MISSING] {f}")

if __name__ == "__main__":
    main()
