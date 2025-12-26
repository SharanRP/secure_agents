"""
Arbiter Simulator - CLI Runner

Run simulations from the command line.

Usage:
    python -m arbiter.simulator.runner --scenario onboarding
    python -m arbiter.simulator.runner --all
    python -m arbiter.simulator.runner --list
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Optional

from arbiter.simulator.scenarios import (
    list_scenarios,
    run_scenario,
    run_all_scenarios,
    ScenarioResult,
)


def print_banner() -> None:
    """Print the Arbiter banner."""
    print("""
    ╔═══════════════════════════════════════════════════╗
    ║                                                   ║
    ║   ░█▀▀█ █▀▀█ █▀▀▄ ░▀░ ▀▀█▀▀ █▀▀ █▀▀█            ║
    ║   ▒█▄▄█ █▄▄▀ █▀▀▄ ▀█▀ ░░█░░ █▀▀ █▄▄▀            ║
    ║   ▒█░▒█ ▀░▀▀ ▀▀▀░ ▀▀▀ ░░▀░░ ▀▀▀ ▀░▀▀            ║
    ║                                                   ║
    ║   Multi-Agent Identity & Integrity Simulator      ║
    ╚═══════════════════════════════════════════════════╝
    """)


def run_single_scenario(name: str, output_json: bool = False) -> bool:
    """Run a single scenario.
    
    Args:
        name: Scenario name
        output_json: If True, output JSON instead of report
        
    Returns:
        True if scenario succeeded
    """
    try:
        result = run_scenario(name)
        
        if output_json:
            print(result.to_json())
        else:
            result.print_report()
        
        return result.success
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return False


def run_all(output_json: bool = False) -> bool:
    """Run all scenarios.
    
    Args:
        output_json: If True, output JSON instead of report
        
    Returns:
        True if all scenarios succeeded
    """
    results = run_all_scenarios()
    
    if output_json:
        output = {name: r.to_dict() for name, r in results.items()}
        print(json.dumps(output, indent=2))
    else:
        print("\n" + "="*60)
        print("RUNNING ALL SCENARIOS")
        print("="*60)
        
        for result in results.values():
            result.print_report()
        
        # Summary
        passed = sum(1 for r in results.values() if r.success)
        total = len(results)
        
        print("\n" + "="*60)
        print(f"SUMMARY: {passed}/{total} scenarios passed")
        print("="*60 + "\n")
    
    return all(r.success for r in results.values())


def main() -> int:
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Arbiter Multi-Agent Simulator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python -m arbiter.simulator.runner --list
  python -m arbiter.simulator.runner --scenario onboarding
  python -m arbiter.simulator.runner --all
  python -m arbiter.simulator.runner --scenario revocation --json
        """,
    )
    
    parser.add_argument(
        "--scenario", "-s",
        type=str,
        help="Name of scenario to run",
    )
    
    parser.add_argument(
        "--all", "-a",
        action="store_true",
        help="Run all scenarios",
    )
    
    parser.add_argument(
        "--list", "-l",
        action="store_true",
        help="List available scenarios",
    )
    
    parser.add_argument(
        "--json", "-j",
        action="store_true",
        help="Output results as JSON",
    )
    
    parser.add_argument(
        "--quiet", "-q",
        action="store_true",
        help="Suppress banner",
    )
    
    args = parser.parse_args()
    
    if not args.quiet and not args.json:
        print_banner()
    
    if args.list:
        scenarios = list_scenarios()
        if args.json:
            print(json.dumps({"scenarios": scenarios}))
        else:
            print("Available scenarios:")
            for name in scenarios:
                print(f"  - {name}")
        return 0
    
    if args.all:
        success = run_all(args.json)
        return 0 if success else 1
    
    if args.scenario:
        success = run_single_scenario(args.scenario, args.json)
        return 0 if success else 1
    
    # No action specified
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
