from glider import *


def query():
    """
    @title: Cross-Contract Storage Collision in Complex Inheritance
    @description: Detects storage collision vulnerabilities in complex proxy
    patterns with multi-level inheritance, interfaces, and abstract contracts.
    
    Extends the basic UUPS/proxy storage collision detection to handle:
    1. Deep inheritance chains (5+ levels)
    2. Multiple inheritance with state variables
    3. Interface implementations with conflicting state
    4. Abstract contract storage gaps
    5. Mixin patterns with overlapping storage
    6. Upgradeable contracts with version skipping
    
    Storage Collision Occurs:
    - Implementation defines storage in slot N
    - Proxy has different storage in slot N
    - During upgrade, storage layout conflict
    - Or between upgrade versions
    - State variables get written to wrong slots
    - Attacker can gain admin privileges, drain funds
    
    Advanced Collision Patterns:
    1. Indirect collisions via inherited contracts
    2. Storage gaps not properly sized
    3. Storage layout changing between versions
    4. Initialization order issues
    5. Diamond pattern (multi-facet) collisions
    
    Real-World Examples:
    - OpenZeppelin UUPS bug (2024) - Non-constant roles
    - Compound Governor delegate collision
    - Multiple proxy upgrade disasters
    
    This query targets scenarios missed by basic queries:
    - Contracts with 3+ levels of inheritance
    - Multiple implementation paths
    - Version-to-version storage changes
    - Mixin patterns with state
    
    @author: Hackerdemy Team
    @tags: storage collision, proxy, upgradeable, inheritance, UUPS
    @references:
    - https://docs.openzeppelin.com/upgrades-plugins/1.x/proxies
    - https://eips.ethereum.org/EIPS/eip-1967
    - https://blog.openzeppelin.com/
    """
    
    # Find upgradeable and proxy-related contracts
    upgradeable_patterns = [
        "upgradeTo", "upgradeToAndCall", "_authorizeUpgrade",
        "initialize", "initialized", "_gap", "delegatecall"
    ]
    
    # Also look for common proxy implementation indicators
    proxy_patterns = [
        "proxy", "implementation", "delegate", "upgrade",
        "fallback", "receive", "_checkOwner"
    ]
    
    complex_contracts = (
        Contracts()
        .non_interface_contracts()
        .with_one_of_the_function_names(upgradeable_patterns + proxy_patterns)
        .exec(150)
    )
    
    vulnerable_contracts = []
    
    for contract in complex_contracts:
        vulnerabilities = []
        
        # Check 1: Deep inheritance with conflicting storage
        if deep_inheritance_storage_conflict(contract):
            vulnerabilities.append("DEEP_INHERITANCE_CONFLICT")
        
        # Check 2: Gap variables improperly sized
        if gap_variable_issues(contract):
            vulnerabilities.append("GAP_VARIABLE_ISSUES")
        
        # Check 3: Storage layout change between versions
        if storage_layout_version_conflict(contract):
            vulnerabilities.append("STORAGE_LAYOUT_VERSION_CONFLICT")
        
        # Check 4: Multiple inheritance state conflicts
        if multiple_inheritance_state_conflict(contract):
            vulnerabilities.append("MULTIPLE_INHERITANCE_CONFLICT")
        
        # Check 5: Mixin pattern with overlapping storage
        if mixin_storage_overlap(contract):
            vulnerabilities.append("MIXIN_STORAGE_OVERLAP")
        
        # Check 6: Diamond pattern (multi-facet) issues
        if diamond_pattern_collision(contract):
            vulnerabilities.append("DIAMOND_PATTERN_COLLISION")
        
        # Check 7: Initialization not respecting storage layout
        if unsafe_initialization_storage(contract):
            vulnerabilities.append("UNSAFE_INIT_STORAGE")
        
        if vulnerabilities:
            vulnerable_contracts.append(contract)
    
    return vulnerable_contracts


def deep_inheritance_storage_conflict(contract):
    """
    Detect storage conflicts in deep inheritance hierarchies.
    
    Pattern:
    - Contract has 3+ levels of inheritance
    - State variables at different levels
    - Storage slots not properly tracked
    - Collision possible during upgrade
    """
    # Get inheritance chain depth
    base_contracts = contract.direct_base_contracts().exec()
    
    if len(base_contracts) == 0:
        return False
    
    # Check depth of inheritance
    max_depth = 1
    for base in base_contracts:
        depth = get_inheritance_depth(base)
        candidate_depth = depth + 1
        if candidate_depth > max_depth:
            max_depth = candidate_depth
    
    if max_depth < 3:
        # Not deep enough to worry about typically
        return False
    
    # Deep inheritance detected, check for state variable conflicts
    all_state_vars = contract.state_variables().exec()
    
    if len(all_state_vars) < 2:
        return False
    
    # Check for gap variables
    has_gaps = any("__gap" in v.name or "_gap" in v.name for v in all_state_vars)
    
    if not has_gaps:
        # No gap variables in deep inheritance = likely vulnerable
        return True
    
    # Check if gap sizes are correct
    # For each level, should have gap of correct size
    # This is complex to verify perfectly without storage layout analysis
    # Heuristic: if more than one contract has state but not all have gaps
    
    base_has_state = any(len(b.state_variables().exec()) > 0 for b in base_contracts)
    
    if base_has_state and not has_gaps:
        return True
    
    return False


def gap_variable_issues(contract):
    """
    Detect improperly sized or missing gap variables.
    
    Pattern:
    - Gap variable too small (should be 50, but is 10)
    - Gap variable missing entirely
    - Gap variable in wrong location
    - Multiple gaps not summing to correct size
    """
    state_vars = contract.state_variables().exec()
    
    gap_vars = [v for v in state_vars if "__gap" in v.name or "_gap" in v.name]
    
    if len(gap_vars) == 0:
        # No gap variables
        # Check if this should have them
        base_contracts = contract.direct_base_contracts().exec()
        
        if len(base_contracts) > 0:
            # Has base contracts but no gap
            return True
    
    # Check gap variable types and sizes
    for gap in gap_vars:
        try:
            gap_type = gap.type()
            
            # Gap should typically be uint256[X] array
            if "uint256" not in gap_type:
                # Wrong type for gap
                return True
            
            # Check size if determinable
            if "[" in gap_type and "]" in gap_type:
                size_str = gap_type[gap_type.find("[")+1:gap_type.find("]")]
                try:
                    size = int(size_str)
                    if size < 50:
                        # Gap too small for typical upgrade scenarios
                        return True
                except:
                    pass
        except:
            pass
    
    return False


def storage_layout_version_conflict(contract):
    """
    Detect storage layout changes between upgrade versions.
    
    Pattern:
    - Variables removed from middle of contract
    - New variables added in middle
    - Type changed (uint256 -> uint128)
    - Order rearranged
    
    This is very difficult to detect without version history.
    Use heuristics:
    - Check if storage variables match typical patterns
    - Look for suspicious rearrangement comments
    - Check version numbers
    """
    # Get state variables
    state_vars = contract.state_variables().exec()
    
    if len(state_vars) < 3:
        return False
    
    # Check for version-related comments or variables
    source = contract.source_code()
    
    version_indicators = [
        "v1", "v2", "v3", "version", "upgraded",
        "legacy", "deprecated", "old", "new"
    ]
    
    has_version_indicator = any(ind in source.lower() for ind in version_indicators)
    
    if not has_version_indicator:
        return False
    
    # If version indicators present AND no gap variables, likely storage issue
    has_gaps = any("__gap" in v.name or "_gap" in v.name for v in state_vars)
    
    return not has_gaps


def multiple_inheritance_state_conflict(contract):
    """
    Detect state variable conflicts in multiple inheritance.
    
    Pattern:
    - Contract inherits from multiple contracts
    - Both have state variables
    - Storage layout collision possible
    """
    base_contracts = contract.direct_base_contracts().exec()
    
    if len(base_contracts) < 2:
        return False
    
    # Count state variables in each base
    base_vars = []
    for base in base_contracts:
        vars_count = len(base.state_variables().exec())
        if vars_count > 0:
            base_vars.append(vars_count)
    
    # If multiple bases have state, check for protection
    if len(base_vars) >= 2:
        # Multiple inheritance with state
        
        # Check if derived contract has gap or protection
        state_vars = contract.state_variables().exec()
        has_gaps = any("__gap" in v.name or "_gap" in v.name for v in state_vars)
        
        return not has_gaps
    
    return False


def mixin_storage_overlap(contract):
    """
    Detect storage overlap in mixin-style contracts.
    
    Mixin pattern: Multiple traits/mixins with state
    Pattern:
    - Contract implements multiple mixins
    - Mixins have state variables
    - Storage layout not carefully managed
    """
    functions = contract.functions().exec()
    
    # Look for mixin-like patterns
    mixin_patterns = ["_", "Impl", "Storage", "State", "Data"]
    
    is_mixin = any(pattern in contract.name for pattern in mixin_patterns)
    
    if not is_mixin:
        return False
    
    # Check state variables in mixin
    state_vars = contract.state_variables().exec()
    
    if len(state_vars) == 0:
        return False
    
    # Mixin with state variables
    # Check if base contracts also have state
    base_contracts = contract.direct_base_contracts().exec()
    
    has_conflict = False
    for base in base_contracts:
        base_vars = base.state_variables().exec()
        if len(base_vars) > 0:
            has_conflict = True
    
    # If conflict and no gap, vulnerable
    if has_conflict:
        has_gaps = any("__gap" in v.name or "_gap" in v.name for v in state_vars)
        return not has_gaps
    
    return False


def diamond_pattern_collision(contract):
    """
    Detect storage issues in diamond pattern (multi-facet) contracts.
    
    Diamond pattern: Multiple facets with shared storage
    Pattern:
    - Contract references multiple facet implementations
    - Facets share storage via AppStorage struct
    - Facets have separate state
    
    Vulnerable if:
    - AppStorage not used properly
    - Facets define own state outside AppStorage
    - Storage slot collision between facets
    """
    source = contract.source_code()
    
    # Check for diamond pattern indicators
    diamond_patterns = [
        "facet", "AppStorage", "LibDiamond",
        "diamondCut", "facetFunctionSelectors"
    ]
    
    is_diamond = any(pattern in source for pattern in diamond_patterns)
    
    if not is_diamond:
        return False
    
    # For diamond pattern, check if storage is properly centralized
    state_vars = contract.state_variables().exec()
    
    # In proper diamond, most state should be in struct, not direct vars
    direct_state_count = len(state_vars)
    
    if direct_state_count > 3:
        # Too many direct state variables in diamond
        # Likely facets defined own state
        return True
    
    return False


def unsafe_initialization_storage(contract):
    """
    Detect unsafe initialization that doesn't respect storage layout.
    
    Pattern:
    - initialize() function that writes to storage
    - Doesn't account for proxy storage
    - Doesn't use proper storage patterns
    - Could overwrite proxy variables
    """
    functions = contract.functions().exec()
    
    init_funcs = [f for f in functions 
                  if f.name in ["initialize", "__init__", "init"]]
    
    if len(init_funcs) == 0:
        return False
    
    for func in init_funcs:
        instructions = func.instructions().exec()
        
        # Count storage writes
        storage_writes = [i for i in instructions if i.is_storage_write()]
        
        if len(storage_writes) == 0:
            continue
        
        # Check if initialization is protected
        # Should check that it's only called once
        
        source = func.source_code()
        
        is_protected = ("initializer" in source or 
                       "onlyInitializing" in source or
                       "require(" in source and "initialized" in source)
        
        if not is_protected:
            # Unsafe initialization
            return True
    
    return False


def get_inheritance_depth(contract):
    """
    Get the depth of inheritance chain from a contract.
    """
    bases = contract.direct_base_contracts().exec()
    
    if len(bases) == 0:
        return 0
    
    max_depth = 0
    for base in bases:
        depth = get_inheritance_depth(base)
        candidate = depth + 1
        if candidate > max_depth:
            max_depth = candidate
    
    return max_depth
    return max_depth
