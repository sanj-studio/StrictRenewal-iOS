#!/usr/bin/env python3
from pathlib import Path

root = Path(__file__).resolve().parent.parent
pbx_dir = root / "StrictRenewal.xcodeproj"
pbx_dir.mkdir(parents=True, exist_ok=True)

pbx = """// !$*UTF8*$!
{
\tarchiveVersion = 1;
\tclasses = {
\t};
\tobjectVersion = 56;
\tobjects = {
/* Begin PBXBuildFile section */
\t\tAA0000010000000000000001 /* StrictRenewalApp.swift in Sources */ = {isa = PBXBuildFile; fileRef = AA0000020000000000000001 /* StrictRenewalApp.swift */; };
\t\tAA0000010000000000000002 /* ContentView.swift in Sources */ = {isa = PBXBuildFile; fileRef = AA0000020000000000000002 /* ContentView.swift */; };
\t\tAA0000010000000000000003 /* VerificationViewModel.swift in Sources */ = {isa = PBXBuildFile; fileRef = AA0000020000000000000003 /* VerificationViewModel.swift */; };
\t\tAA0000010000000000000006 /* ExpirationReminderManager.swift in Sources */ = {isa = PBXBuildFile; fileRef = AA0000020000000000000004 /* ExpirationReminderManager.swift */; };
\t\tAA0000010000000000000007 /* SettingsView.swift in Sources */ = {isa = PBXBuildFile; fileRef = AA0000020000000000000005 /* SettingsView.swift */; };
\t\tAA0000010000000000000008 /* L10n.swift in Sources */ = {isa = PBXBuildFile; fileRef = AA0000020000000000000006 /* L10n.swift */; };
\t\tAA0000010000000000000009 /* Assets.xcassets in Resources */ = {isa = PBXBuildFile; fileRef = AA0000020000000000000007 /* Assets.xcassets */; };
\t\tAA0000010000000000000004 /* StrictRenewalCore in Frameworks */ = {isa = PBXBuildFile; productRef = BB0000010000000000000001 /* StrictRenewalCore */; };
\t\tAA0000010000000000000005 /* SideSign in Frameworks */ = {isa = PBXBuildFile; productRef = BB0000010000000000000002 /* SideSign */; };
/* End PBXBuildFile section */

/* Begin PBXFileReference section */
\t\tAA0000020000000000000001 /* StrictRenewalApp.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = StrictRenewalApp.swift; sourceTree = "<group>"; };
\t\tAA0000020000000000000002 /* ContentView.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = ContentView.swift; sourceTree = "<group>"; };
\t\tAA0000020000000000000003 /* VerificationViewModel.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = VerificationViewModel.swift; sourceTree = "<group>"; };
\t\tAA0000020000000000000004 /* ExpirationReminderManager.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = ExpirationReminderManager.swift; sourceTree = "<group>"; };
\t\tAA0000020000000000000005 /* SettingsView.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = SettingsView.swift; sourceTree = "<group>"; };
\t\tAA0000020000000000000006 /* L10n.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = L10n.swift; sourceTree = "<group>"; };
\t\tAA0000020000000000000007 /* Assets.xcassets */ = {isa = PBXFileReference; lastKnownFileType = folder.assetcatalog; path = Assets.xcassets; sourceTree = "<group>"; };
\t\tAA0000020000000000000010 /* StrictRenewal.app */ = {isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = StrictRenewal.app; sourceTree = BUILT_PRODUCTS_DIR; };
/* End PBXFileReference section */

/* Begin PBXFrameworksBuildPhase section */
\t\tCC0000010000000000000001 /* Frameworks */ = {
\t\t\tisa = PBXFrameworksBuildPhase;
\t\t\tbuildActionMask = 2147483647;
\t\t\tfiles = (
\t\t\t\tAA0000010000000000000004 /* StrictRenewalCore in Frameworks */,
\t\t\t\tAA0000010000000000000005 /* SideSign in Frameworks */,
\t\t\t);
\t\t\trunOnlyForDeploymentPostprocessing = 0;
\t\t};
/* End PBXFrameworksBuildPhase section */

/* Begin PBXGroup section */
\t\tDD0000010000000000000001 = {
\t\t\tisa = PBXGroup;
\t\t\tchildren = (
\t\t\t\tDD0000010000000000000002 /* StrictRenewalApp */,
\t\t\t\tAA0000020000000000000007 /* Assets.xcassets */,
\t\t\t\tDD0000010000000000000003 /* Products */,
\t\t\t);
\t\t\tsourceTree = "<group>";
\t\t};
\t\tDD0000010000000000000002 /* StrictRenewalApp */ = {
\t\t\tisa = PBXGroup;
\t\t\tchildren = (
\t\t\t\tAA0000020000000000000001 /* StrictRenewalApp.swift */,
\t\t\t\tAA0000020000000000000002 /* ContentView.swift */,
\t\t\t\tAA0000020000000000000003 /* VerificationViewModel.swift */,
\t\t\t\tAA0000020000000000000004 /* ExpirationReminderManager.swift */,
\t\t\t\tAA0000020000000000000005 /* SettingsView.swift */,
\t\t\t\tAA0000020000000000000006 /* L10n.swift */,
\t\t\t);
\t\t\tpath = Sources/StrictRenewalApp;
\t\t\tsourceTree = "<group>";
\t\t};
\t\tDD0000010000000000000003 /* Products */ = {
\t\t\tisa = PBXGroup;
\t\t\tchildren = (
\t\t\t\tAA0000020000000000000010 /* StrictRenewal.app */,
\t\t\t);
\t\t\tname = Products;
\t\t\tsourceTree = "<group>";
\t\t};
/* End PBXGroup section */

/* Begin PBXNativeTarget section */
\t\tEE0000010000000000000001 /* StrictRenewal */ = {
\t\t\tisa = PBXNativeTarget;
\t\t\tbuildConfigurationList = FF0000010000000000000002 /* Build configuration list for PBXNativeTarget "StrictRenewal" */;
\t\t\tbuildPhases = (
\t\t\t\tCC0000020000000000000001 /* Sources */,
\t\t\t\tCC0000010000000000000001 /* Frameworks */,
\t\t\t\tCC0000030000000000000001 /* Resources */,
\t\t\t);
\t\t\tbuildRules = (
\t\t\t);
\t\t\tdependencies = (
\t\t\t);
\t\t\tname = StrictRenewal;
\t\t\tpackageProductDependencies = (
\t\t\t\tBB0000010000000000000001 /* StrictRenewalCore */,
\t\t\t\tBB0000010000000000000002 /* SideSign */,
\t\t\t);
\t\t\tproductName = StrictRenewal;
\t\t\tproductReference = AA0000020000000000000010 /* StrictRenewal.app */;
\t\t\tproductType = "com.apple.product-type.application";
\t\t};
/* End PBXNativeTarget section */

/* Begin PBXProject section */
\t\tEE0000010000000000000000 /* Project object */ = {
\t\t\tisa = PBXProject;
\t\t\tattributes = {
\t\t\t\tBuildIndependentTargetsInParallel = 1;
\t\t\t\tLastSwiftUpdateCheck = 1600;
\t\t\t\tLastUpgradeCheck = 1600;
\t\t\t};
\t\t\tbuildConfigurationList = FF0000010000000000000001 /* Build configuration list for PBXProject "StrictRenewal" */;
\t\t\tcompatibilityVersion = "Xcode 14.0";
\t\t\tdevelopmentRegion = zh_CN;
\t\t\thasScannedForEncodings = 0;
\t\t\tknownRegions = (
\t\t\t\tzh_CN,
\t\t\t\ten,
\t\t\t);
\t\t\tmainGroup = DD0000010000000000000001;
\t\t\tpackageReferences = (
\t\t\t\tBB0000020000000000000001 /* XCLocalSwiftPackageReference "." */,
\t\t\t);
\t\t\tproductRefGroup = DD0000010000000000000003 /* Products */;
\t\t\tprojectDirPath = "";
\t\t\tprojectRoot = "";
\t\t\ttargets = (
\t\t\t\tEE0000010000000000000001 /* StrictRenewal */,
\t\t\t);
\t\t};
/* End PBXProject section */

/* Begin PBXSourcesBuildPhase section */
\t\tCC0000020000000000000001 /* Sources */ = {
\t\t\tisa = PBXSourcesBuildPhase;
\t\t\tbuildActionMask = 2147483647;
\t\t\tfiles = (
\t\t\t\tAA0000010000000000000001 /* StrictRenewalApp.swift in Sources */,
\t\t\t\tAA0000010000000000000002 /* ContentView.swift in Sources */,
\t\t\t\tAA0000010000000000000003 /* VerificationViewModel.swift in Sources */,
\t\t\t\tAA0000010000000000000006 /* ExpirationReminderManager.swift in Sources */,
\t\t\t\tAA0000010000000000000007 /* SettingsView.swift in Sources */,
\t\t\t\tAA0000010000000000000008 /* L10n.swift in Sources */,
\t\t\t);
\t\t\trunOnlyForDeploymentPostprocessing = 0;
\t\t};
/* End PBXSourcesBuildPhase section */

/* Begin PBXResourcesBuildPhase section */
\t\tCC0000030000000000000001 /* Resources */ = {
\t\t\tisa = PBXResourcesBuildPhase;
\t\t\tbuildActionMask = 2147483647;
\t\t\tfiles = (
\t\t\t\tAA0000010000000000000009 /* Assets.xcassets in Resources */,
\t\t\t);
\t\t\trunOnlyForDeploymentPostprocessing = 0;
\t\t};
/* End PBXResourcesBuildPhase section */

/* Begin XCBuildConfiguration section */
\t\tFF0000020000000000000001 /* Debug */ = {
\t\t\tisa = XCBuildConfiguration;
\t\t\tbuildSettings = {
\t\t\t\tCLANG_ENABLE_MODULES = YES;
\t\t\t\tIPHONEOS_DEPLOYMENT_TARGET = 17.0;
\t\t\t\tSDKROOT = iphoneos;
\t\t\t\tSR_CODE_SIGN_STYLE = Automatic;
\t\t\t\tSR_DEVELOPMENT_TEAM = "";
\t\t\t\tSR_PRODUCT_BUNDLE_ID = com.sanjstudio.strictrenewal;
\t\t\t\tSR_PROVISIONING_PROFILE_SPECIFIER = "";
\t\t\t\tSWIFT_STRICT_CONCURRENCY = complete;
\t\t\t\tSWIFT_VERSION = 6.0;
\t\t\t\tTARGETED_DEVICE_FAMILY = 1;
\t\t\t};
\t\t\tname = Debug;
\t\t};
\t\tFF0000020000000000000002 /* Release */ = {
\t\t\tisa = XCBuildConfiguration;
\t\t\tbuildSettings = {
\t\t\t\tCLANG_ENABLE_MODULES = YES;
\t\t\t\tIPHONEOS_DEPLOYMENT_TARGET = 17.0;
\t\t\t\tSDKROOT = iphoneos;
\t\t\t\tSR_CODE_SIGN_STYLE = Automatic;
\t\t\t\tSR_DEVELOPMENT_TEAM = "";
\t\t\t\tSR_PRODUCT_BUNDLE_ID = com.sanjstudio.strictrenewal;
\t\t\t\tSR_PROVISIONING_PROFILE_SPECIFIER = "";
\t\t\t\tSWIFT_STRICT_CONCURRENCY = complete;
\t\t\t\tSWIFT_VERSION = 6.0;
\t\t\t\tTARGETED_DEVICE_FAMILY = 1;
\t\t\t};
\t\t\tname = Release;
\t\t};
\t\tFF0000020000000000000003 /* Debug */ = {
\t\t\tisa = XCBuildConfiguration;
\t\t\tbuildSettings = {
\t\t\t\tASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;
\t\t\t\tCODE_SIGN_ENTITLEMENTS = Config/StrictRenewal.entitlements;
\t\t\t\tCODE_SIGN_IDENTITY = "Apple Development";
\t\t\t\tCODE_SIGN_STYLE = "$(SR_CODE_SIGN_STYLE)";
\t\t\t\tCURRENT_PROJECT_VERSION = 0804;
\t\t\t\tDEVELOPMENT_TEAM = "$(SR_DEVELOPMENT_TEAM)";
\t\t\t\tINFOPLIST_FILE = Config/Info.plist;
\t\t\t\tLD_RUNPATH_SEARCH_PATHS = "$(inherited) @executable_path/Frameworks";
\t\t\t\tMARKETING_VERSION = 0.8.4;
\t\t\t\tPRODUCT_BUNDLE_IDENTIFIER = "$(SR_PRODUCT_BUNDLE_ID)";
\t\t\t\tPRODUCT_NAME = StrictRenewal;
\t\t\t\tPROVISIONING_PROFILE_SPECIFIER = "$(SR_PROVISIONING_PROFILE_SPECIFIER)";
\t\t\t\tSWIFT_OPTIMIZATION_LEVEL = "-Onone";
\t\t\t};
\t\t\tname = Debug;
\t\t};
\t\tFF0000020000000000000004 /* Release */ = {
\t\t\tisa = XCBuildConfiguration;
\t\t\tbuildSettings = {
\t\t\t\tASSETCATALOG_COMPILER_APPICON_NAME = AppIcon;
\t\t\t\tCODE_SIGN_ENTITLEMENTS = Config/StrictRenewal.entitlements;
\t\t\t\tCODE_SIGN_IDENTITY = "Apple Development";
\t\t\t\tCODE_SIGN_STYLE = "$(SR_CODE_SIGN_STYLE)";
\t\t\t\tCURRENT_PROJECT_VERSION = 0804;
\t\t\t\tDEVELOPMENT_TEAM = "$(SR_DEVELOPMENT_TEAM)";
\t\t\t\tINFOPLIST_FILE = Config/Info.plist;
\t\t\t\tLD_RUNPATH_SEARCH_PATHS = "$(inherited) @executable_path/Frameworks";
\t\t\t\tMARKETING_VERSION = 0.8.4;
\t\t\t\tPRODUCT_BUNDLE_IDENTIFIER = "$(SR_PRODUCT_BUNDLE_ID)";
\t\t\t\tPRODUCT_NAME = StrictRenewal;
\t\t\t\tPROVISIONING_PROFILE_SPECIFIER = "$(SR_PROVISIONING_PROFILE_SPECIFIER)";
\t\t\t\tSWIFT_OPTIMIZATION_LEVEL = "-O";
\t\t\t};
\t\t\tname = Release;
\t\t};
/* End XCBuildConfiguration section */

/* Begin XCConfigurationList section */
\t\tFF0000010000000000000001 /* Build configuration list for PBXProject "StrictRenewal" */ = {
\t\t\tisa = XCConfigurationList;
\t\t\tbuildConfigurations = (
\t\t\t\tFF0000020000000000000001 /* Debug */,
\t\t\t\tFF0000020000000000000002 /* Release */,
\t\t\t);
\t\t\tdefaultConfigurationIsVisible = 0;
\t\t\tdefaultConfigurationName = Release;
\t\t};
\t\tFF0000010000000000000002 /* Build configuration list for PBXNativeTarget "StrictRenewal" */ = {
\t\t\tisa = XCConfigurationList;
\t\t\tbuildConfigurations = (
\t\t\t\tFF0000020000000000000003 /* Debug */,
\t\t\t\tFF0000020000000000000004 /* Release */,
\t\t\t);
\t\t\tdefaultConfigurationIsVisible = 0;
\t\t\tdefaultConfigurationName = Release;
\t\t};
/* End XCConfigurationList section */

/* Begin XCLocalSwiftPackageReference section */
\t\tBB0000020000000000000001 /* XCLocalSwiftPackageReference "." */ = {
\t\t\tisa = XCLocalSwiftPackageReference;
\t\t\trelativePath = .;
\t\t};
/* End XCLocalSwiftPackageReference section */

/* Begin XCSwiftPackageProductDependency section */
\t\tBB0000010000000000000001 /* StrictRenewalCore */ = {
\t\t\tisa = XCSwiftPackageProductDependency;
\t\t\tproductName = StrictRenewalCore;
\t\t};
\t\tBB0000010000000000000002 /* SideSign */ = {
\t\t\tisa = XCSwiftPackageProductDependency;
\t\t\tproductName = SideSign;
\t\t};
/* End XCSwiftPackageProductDependency section */
\t};
\trootObject = EE0000010000000000000000 /* Project object */;
}
"""
(pbx_dir / "project.pbxproj").write_text(pbx)
print("Generated", pbx_dir / "project.pbxproj")
