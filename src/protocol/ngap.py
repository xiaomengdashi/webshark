#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
NGAP协议解析器

NGAP (Next Generation Application Protocol) 是3GPP定义的ASN.1协议
使用PER (Packed Encoding Rules) 编码
参考: 3GPP TS 38.413
"""

from PyQt6.QtWidgets import QTreeWidgetItem
from PyQt6.QtGui import QBrush, QColor
import struct


class NGAPParser:
    """NGAP协议解析器类"""

    # NGAP PDU类型
    PDU_TYPES = {
        0: 'initiatingMessage',
        1: 'successfulOutcome',
        2: 'unsuccessfulOutcome',
        3: 'outcomeFromTheUE',
        4: 'outcomeFromTheUE_OverN2',
        5: 'outcomeFromTheUE_OverN3_IAB',
        6: 'nonUErelatedNGAP',
        7: 'privateMessage',
    }

    # Procedure Codes (过程代码)
    PROCEDURE_CODES = {
        0: 'ErrorIndication',
        1: 'NonUEAssociatedNGAPprocedure',
        2: 'UEAssociatedNGAPprocedure',
        3: 'OverloadStart',
        4: 'OverloadStop',
        5: 'PWSRestartIndicator',
        6: 'PWSFailureIndication',
        7: 'DownlinkRANConfigurationTransfer',
        8: 'UplinkRANConfigurationTransfer',
        9: 'PrivateMessage',
        10: 'RerouteNASRequest',
        11: 'RANConfigurationUpdate',
        12: 'AMFConfigurationUpdate',
        13: 'NGReset',
        14: 'NGSetup',
        15: 'AMFStatusIndication',
        16: 'TraceStart',
        17: 'TraceFailureIndication',
        18: 'DeactivateTrace',
        19: 'CellTrafficTrace',
        20: 'LocationReportingControl',
        21: 'LocationReportingFailureIndication',
        22: 'LocationReport',
        23: 'UEContextModificationRequest',
        24: 'RRCInactiveTransitionReport',
        25: 'UplinkRIMInformationTransfer',
        26: 'DownlinkRIMInformationTransfer',
        27: 'RInformationExchange',
        28: 'UEContextReleaseCommand',
        29: 'PDUSessionResourceSetup',
        30: 'PDUSessionResourceModify',
        31: 'PDUSessionResourceRelease',
        32: 'UEContextModificationRequest',
        33: 'InitialContextSetup',
        34: 'UEContextReleaseRequest',
        35: 'UEContextModificationConfirm',
        36: 'UEContextModificationRefuse',
        37: 'PDUSessionResourceModifyIndication',
        38: 'PDUSessionResourceModifyConfirm',
        39: 'PDUSessionResourceReleaseCommand',
        40: 'PDUSessionResourceSetupResponse',
        41: 'PathSwitchRequest',
        42: 'HandoverResourceAllocation',
        43: 'HandoverRequest',
        44: 'HandoverRequestAcknowledge',
        45: 'HandoverCommand',
        46: 'HandoverPreparationFailure',
        47: 'HandoverCancel',
        48: 'HandoverNotify',
        49: 'UEContextModificationRequired',
        50: 'DownlinkRANStatusTransfer',
        51: 'UplinkRANStatusTransfer',
        52: 'HandoverSuccess',
        53: 'HandoverFailure',
        54: 'RetrieveUEInformation',
        55: 'UEInformationTransfer',
        56: 'UplinkNASTransport',
        57: 'DownlinkNASTransport',
        58: 'RerouteNASRequest',
        59: 'NGAPHandoverCancel',
        60: 'UEContextModificationIndication',
        61: 'SecondaryRATDataUsageReport',
        62: 'UEContextResume',
        63: 'UEContextSuspend',
        64: 'RANCPUloadIndication',
        65: 'WriteReplaceWarning',
        66: 'PWSCancel',
        67: 'Kill',
        68: 'UplinkUEAssociatedNRPPaTransport',
        69: 'DownlinkUEAssociatedNRPPaTransport',
        70: 'UplinkNonUEAssociatedNRPPaTransport',
        71: 'DownlinkNonUEAssociatedNRPPaTransport',
        72: 'TraceStart',
        73: 'TraceDeactivate',
        74: 'ConfigureUplinkTNL',
        75: 'AlertFlag',
        76: 'DownlinkUEAssociatedLPPTransport',
        77: 'UplinkUEAssociatedLPPTransport',
        78: 'UplinkNonUEAssociatedLPPTransport',
        79: 'DownlinkNonUEAssociatedLPPTransport',
        80: 'UEContextResume',
        81: 'UERadioCapabilityInfoIndication',
        82: 'UECapabilityInfoCheck',
        83: 'SNAccessInformation',
        84: 'LocationReport',
        85: 'ClockSynchronization',
        86: 'BroadcastAreaUpdate',
        87: 'UnnecessaryUEConnectedNGAPProcedure',
        88: 'RANNodeReconfigurationComplete',
        89: 'RANNodeReconfigurationPreparation',
        90: 'PrivateMessage',
        91: 'NGRANConfigurationUpdate',
        92: 'AMFCPRelocationIndication',
        93: 'UENGAPPaging',
        94: 'DataForwardingStarted',
        95: 'DataForwardingOutofOrder',
        96: 'DataForwardingFailureIndication',
        97: 'DataForwardingStatusReport',
        98: 'SecondaryNodeRelease',
        99: 'SuspendRequest',
        100: 'SuspendResumeFailureIndication',
        101: 'UEContextResumeFailureIndication',
        102: 'DataReport',
        103: 'DualConnectivityChannelModification',
        104: 'SecondaryRATDataUsageReport',
        105: 'UEContextSuspendRequest',
        106: 'EarlyDataForwardingRequest',
        107: 'EarlyDataForwardingResponse',
        108: 'EarlyDataForwardingFailureIndication',
        109: 'RNReconfiguration',
        110: 'RNReconfigurationComplete',
        111: 'RNReconfigurationFailure',
        112: 'RerouteNASRequest',
        113: 'SystemTimeChange',
        114: 'DataForwardingAddressIndication',
        115: 'DataForwardingTNLAddressIndication',
        116: 'UEContextResumeComplete',
        117: 'UEContextResumeReject',
        118: 'PositioningInformationExchange',
        119: 'PositioningInformationReport',
        120: 'PositioningInformationFailureIndication',
        121: 'PositioningActivation',
        122: 'PositioningDeactivation',
        123: 'UEContextModificationResponse',
        124: 'UENGAPPaging',
        125: 'NRPPaTransport',
        126: 'RANConfigurationUpdate',
        127: 'AMFConfigurationUpdate',
        128: 'GNBConfigurationUpdate',
        129: 'SecondaryRATDataUsageReport',
        130: 'UplinkRIMInformationTransfer',
        131: 'DownlinkRIMInformationTransfer',
        132: 'SecondaryRATDataUsageReport',
        133: 'CellTrafficTrace',
        134: 'UENGAPPaging',
        135: 'RANConfigurationUpdate',
        136: 'AMFConfigurationUpdate',
        137: 'HandoverCancel',
        138: 'HandoverPreparationFailure',
        139: 'HandoverSuccess',
        140: 'HandoverFailure',
        141: 'HandoverRequest',
        142: 'HandoverRequestAcknowledge',
        143: 'HandoverCommand',
        144: 'HandoverResourceAllocation',
        145: 'UEContextModificationRequest',
        146: 'InitialContextSetup',
        147: 'UEContextModificationResponse',
        148: 'UEContextModificationConfirm',
        149: 'UEContextModificationIndication',
        150: 'UEContextModificationRefuse',
        151: 'RANStatusTransfer',
        152: 'DataForwardingAddressIndication',
        153: 'UplinkRANStatusTransfer',
        154: 'DownlinkRANStatusTransfer',
        155: 'SecondaryNodeRelease',
        156: 'PDUSessionResourceSetup',
        157: 'PDUSessionResourceModify',
        158: 'PDUSessionResourceRelease',
        159: 'PathSwitchRequest',
        160: 'HandoverRequestAcknowledge',
        161: 'UEContextReleaseRequest',
        162: 'UEContextReleaseCommand',
        163: 'UEContextResume',
        164: 'UEContextResumeFailureIndication',
        165: 'UEContextResumeComplete',
        166: 'UEContextResumeReject',
        167: 'UplinkNASTransport',
        168: 'DownlinkNASTransport',
        169: 'RerouteNASRequest',
        170: 'WriteReplaceWarning',
        171: 'PWSCancel',
        172: 'Kill',
        173: 'UEContextResumeRequest',
        174: 'UEContextSuspendRequest',
        175: 'DataForwardingStarted',
        176: 'DataForwardingOutofOrder',
        177: 'DataForwardingFailureIndication',
        178: 'DataForwardingStatusReport',
        179: 'HandoverNotify',
        180: 'PDUSessionResourceSetupResponse',
        181: 'PDUSessionResourceModifyConfirm',
        182: 'PDUSessionResourceReleaseCommand',
        183: 'PDUSessionResourceModifyIndication',
        184: 'UplinkNonUEAssociatedNRPPaTransport',
        185: 'DownlinkNonUEAssociatedNRPPaTransport',
        186: 'UplinkUEAssociatedNRPPaTransport',
        187: 'DownlinkUEAssociatedNRPPaTransport',
        188: 'RIMInformationTransfer',
        189: 'UplinkUEAssociatedNRPPaTransport',
        190: 'DownlinkUEAssociatedNRPPaTransport',
        191: 'UplinkNonUEAssociatedNRPPaTransport',
        192: 'DownlinkNonUEAssociatedNRPPaTransport',
        193: 'NRPPaTransport',
        194: 'SystemTimeChange',
        195: 'PositioningInformationExchange',
        196: 'PositioningInformationReport',
        197: 'PositioningInformationFailureIndication',
        198: 'PositioningActivation',
        199: 'PositioningDeactivation',
        200: 'HandoverResourceAllocation',
        201: 'HandoverRequest',
        202: 'HandoverRequestAcknowledge',
        203: 'HandoverCommand',
        204: 'HandoverPreparationFailure',
        205: 'HandoverCancel',
        206: 'HandoverNotify',
        207: 'HandoverSuccess',
        208: 'HandoverFailure',
        209: 'RANStatusTransfer',
        210: 'UplinkRANStatusTransfer',
        211: 'DownlinkRANStatusTransfer',
        212: 'SecondaryNodeRelease',
        213: 'PDUSessionResourceSetup',
        214: 'PDUSessionResourceModify',
        215: 'PDUSessionResourceRelease',
        216: 'PathSwitchRequest',
        217: 'HandoverRequestAcknowledge',
        218: 'UEContextReleaseRequest',
        219: 'UEContextReleaseCommand',
        220: 'UEContextResume',
        221: 'UEContextResumeFailureIndication',
        222: 'UEContextResumeComplete',
        223: 'UEContextResumeReject',
        224: 'UplinkNASTransport',
        225: 'DownlinkNASTransport',
        226: 'RerouteNASRequest',
        227: 'WriteReplaceWarning',
        228: 'PWSCancel',
        229: 'Kill',
        230: 'UEContextResumeRequest',
        231: 'UEContextSuspendRequest',
        232: 'DataForwardingStarted',
        233: 'DataForwardingOutofOrder',
        234: 'DataForwardingFailureIndication',
        235: 'DataForwardingStatusReport',
        236: 'HandoverNotify',
        237: 'PDUSessionResourceSetupResponse',
        238: 'PDUSessionResourceModifyConfirm',
        239: 'PDUSessionResourceReleaseCommand',
        240: 'PDUSessionResourceModifyIndication',
        241: 'UplinkNonUEAssociatedNRPPaTransport',
        242: 'DownlinkNonUEAssociatedNRPPaTransport',
        243: 'UplinkUEAssociatedNRPPaTransport',
        244: 'DownlinkUEAssociatedNRPPaTransport',
        245: 'RIMInformationTransfer',
        246: 'UplinkUEAssociatedNRPPaTransport',
        247: 'DownlinkUEAssociatedNRPPaTransport',
        248: 'UplinkNonUEAssociatedNRPPaTransport',
        249: 'DownlinkNonUEAssociatedNRPPaTransport',
        250: 'NRPPaTransport',
        251: 'SystemTimeChange',
        252: 'PositioningInformationExchange',
        253: 'PositioningInformationReport',
        254: 'PositioningInformationFailureIndication',
        255: 'PositioningActivation',
        256: 'PositioningDeactivation',
        292: 'PDUSessionResourceSetupResponse',
    }

    # Criticality (关键性)
    CRITICALITY = {
        0: 'reject',
        1: 'ignore',
        2: 'notify',
    }

    # IE IDs (Information Element IDs) - 精简版，只包含常用的
    IE_IDS = {
        1: 'AMF-UE-NGAP-ID',
        2: 'RAN-UE-NGAP-ID',
        3: 'RAN-NGAP-ID',
        4: 'AMF-PDUSessionResourceSetupList',
        5: 'RAN-PDUSessionResourceSetupList',
        6: 'RAN-PDUSessionResourceSetupResponseList',
        7: 'RAN-PDUSessionResourceSetupUnsuccessfulTransferList',
        8: 'RAN-PDUSessionResourceModifyList',
        9: 'AMF-PDUSessionResourceModifyList',
        10: 'RAN-PDUSessionResourceModifyResponseList',
        11: 'RAN-PDUSessionResourceModifyUnsuccessfulTransferList',
        12: 'RAN-PDUSessionResourceReleaseList',
        13: 'AMF-PDUSessionResourceReleaseList',
        14: 'UE-associatedLogicalNG-connectionList',
        15: 'Non-UE-associatedLogicalNG-connectionList',
        16: 'RAN-Paging',
        17: 'CoreNetworkPaging',
        18: 'FiveG-S-TMSI',
        19: 'UEPagingIdentity',
        20: 'PagingDRX',
        21: 'PagingPriority',
        22: 'TAIListForPaging',
        23: 'PagingProbabilityInformation',
        24: 'NAS-PDU',
        25: 'RAN-Status-Transfer-TransparentContainer',
        26: 'RAN-Status-Transfer-Item',
        27: 'PDUSessionResourceSetupRequestTransfer',
        28: 'PDUSessionResourceSetupResponseTransfer',
        29: 'PDUSessionResourceModifyRequestTransfer',
        30: 'PDUSessionResourceModifyResponseTransfer',
        31: 'PDUSessionResourceReleaseCommandTransfer',
        32: 'RAN-UE-NGAP-ID',
        33: 'OverloadResponse',
        34: 'OverloadStartNSSAIList',
        35: 'PWSFailedNodeList',
        36: 'PDUSessionID',
        37: 'PDUSessionResourceSetupUnsuccessfulTransfer',
        38: 'AMF-Name',
        39: 'ServedGUAMIList',
        40: 'RelativeAMFCapacity',
        41: 'PLMNSupportList',
        42: 'CoreNetworkPagingAssistanceInformationForInactive',
        43: 'RANNodeName',
        44: 'RANNodeName',
        45: 'ConfiguredPagingDRX',
        46: 'ResetType',
        47: 'UE-associatedLogicalNG-connectionItem',
        48: 'Non-UE-associatedLogicalNG-connectionItem',
        49: 'Cause',
        50: 'CriticalityDiagnostics',
        51: 'GlobalRANNodeID',
        52: 'TAI',
        53: 'BroadcastCancelledAreaList',
        54: 'EmergencyAreaID',
        55: 'WarningAreaList',
        56: 'WarningType',
        57: 'WarningMessageContents',
        58: 'WarningSecurityInfo',
        59: 'DataForwardingResponse',
        60: 'DataForwardingNotPossibleList',
        61: 'DataForwardingList',
        62: 'DataForwardingItem',
        63: 'DataForwardingResponseItem',
        64: 'CancelAllWarningMessages',
        65: 'WarningMessageResults',
        66: 'TraceStart',
        67: 'TraceFailureIndication',
        68: 'DeactivateTrace',
        69: 'CellTrafficTrace',
        70: 'UERetentionInformation',
        71: 'LocationReportingRequestType',
        72: 'LocationReport',
        73: 'LocationReportingFailureIndication',
        74: 'UEContextReleaseCommand',
        75: 'UEContextReleaseRequest',
        76: 'UEContextReleaseComplete',
        77: 'ReleaseCause',
        78: 'ResetAll',
        79: 'UEContextResumeRequest',
        80: 'UEContextResumeResponse',
        81: 'UEContextResumeFailure',
        82: 'RRCState',
        83: 'UESecurityCapabilities',
        84: 'SecurityKey',
        85: 'LocationReportingControl',
        86: 'DownlinkNASTransport',
        87: 'UplinkNASTransport',
        88: 'RerouteNASRequest',
        89: 'NASDeliveryCause',
        90: 'NGAP-Message',
        91: 'ErrorIndication',
        92: 'PrivateMessage',
        93: 'TrafficLoadReductionIndication',
        94: 'OverloadStart',
        95: 'OverloadStop',
        96: 'LoadLevel',
        97: 'PWSFailedNodeIDList',
        98: 'PWSFailureIndication',
        99: 'PWSRestartIndicator',
        100: 'RANConfigurationUpdate',
        101: 'RANConfigurationUpdateAcknowledge',
        102: 'RANConfigurationUpdateFailure',
        103: 'GNBCUCP',
        104: 'GNBCUCPResourceFailure',
        105: 'GNBCUCPResourceConfiguration',
        106: 'AMFConfigurationUpdate',
        107: 'AMFConfigurationUpdateAcknowledge',
        108: 'AMFConfigurationUpdateFailure',
        109: 'AMFTNLAssociationSetupList',
        110: 'AMFTNLAssociationToRemoveList',
        111: 'AMFTNLAssociationToAddList',
        112: 'TNLAssociationUsage',
        113: 'TNLAssociationTransportLayerAddress',
        114: 'TNLAssociationWeightFactor',
        115: 'TNLAddress',
        116: 'TunnelInterfaceType',
        117: 'UPFTransportLayerInformation',
        118: 'UPFNFInstanceID',
        119: 'AMFTNLAssociationSetup',
        120: 'AMFTNLAssociationRemove',
        121: 'AMFTNLAssociationSetupResponse',
        122: 'AMFTNLAssociationSetupFailure',
        123: 'GNBCUCPConfigurationUpdate',
        124: 'GNBCUCPConfigurationUpdateAcknowledge',
        125: 'GNBCUCPConfigurationUpdateFailure',
        126: 'GNBDUDownlinkTNLInformation',
        127: 'GNBDUUplinkTNLInformation',
        128: 'SCTP-TLAs',
        129: 'SCTP-TLAs',
        130: 'DLNGUUPTNLInformation',
        131: 'ULNGUUPTNLInformation',
        132: 'CPTransportLayerInformation',
        133: 'SecurityContext',
        134: 'UEContextResumeFailure',
        135: 'HandoverRequest',
        136: 'HandoverCommand',
        137: 'HandoverPreparationFailure',
        138: 'HandoverRequestAcknowledge',
        139: 'HandoverCancel',
        140: 'HandoverNotify',
        141: 'UEContextResumeComplete',
        142: 'UEContextResumeReject',
        143: 'LocationReportingRequest',
        144: 'RANStatusTransfer',
        145: 'UERetentionInformation',
        146: 'UEContextSuspend',
        147: 'UEContextSuspendComplete',
        148: 'UEContextSuspendFailure',
        149: 'UEContextSuspendReject',
        150: 'RetrieveUEInformation',
        151: 'RetrieveUEInformationResponse',
        152: 'RetrieveUEInformationFailure',
        153: 'UEInformationTransfer',
        154: 'RIMInformationTransfer',
        155: 'RIMTransfer',
        156: 'RIMInformation',
        157: 'RIMRoutingAddress',
        158: 'RIMAddress',
        159: 'ConfigurationUpdateCommand',
        160: 'ConfigurationUpdateIndication',
        161: 'UEContextModificationRequest',
        162: 'UEContextModificationConfirm',
        163: 'UEContextModificationRefuse',
        164: 'UEContextModificationResponse',
        165: 'UEContextModificationIndication',
        166: 'UEContextModificationFailure',
        167: 'RANCPUloadReport',
        168: 'RANCPUReport',
        169: 'RANCPUThreshold',
        170: 'HighAccuracyPositioningRequested',
        171: 'PositioningInformationExchange',
        172: 'PositioningInformationExchangeFailure',
        173: 'UERadioCapabilityForPaging',
        174: 'UERadioCapability',
        175: 'UERadioCapabilityForPagingOfNB-IoT',
        176: 'UERadioCapabilityForPagingOfeMTC',
        177: 'UERadioCapabilityForPagingOfNB-IoT',
        178: 'UERadioCapabilityForPagingOfeMTC',
        179: 'UERadioCapabilityForPaging',
        180: 'UERadioCapabilityMatchIndicator',
        181: 'UERadioCapabilityMatchRequest',
        182: 'UERadioCapabilityID',
        183: 'NRPPa-PDU',
        184: 'LPPa-PDU',
        185: 'UEContextResumeResponse',
        186: 'UEContextSuspendRequest',
        187: 'TraceActivation',
        188: 'TraceActivationElement',
        189: 'TraceDepth',
        190: 'TraceCollectionEntityIPAddress',
        191: 'NGRANTraceID',
        192: 'TracePropagationParameter',
        193: 'NGRAN-CGI',
        194: 'NGRAN-CGI',
        195: 'RoutingID',
        196: 'NGRAN-CGI',
        197: 'RoutingID',
        198: 'IndexToRFSP',
        199: 'IndexToRFSP',
        200: 'OverloadResponse',
        201: 'OverloadResponse',
        202: 'NGRANCGI',
        203: 'TargetID',
        204: 'TargetID',
        205: 'SourceNGRANNode-ToTargetNGRANNode-TransparentContainer',
        206: 'SourceNGRANNode-ToTargetNGRANNode-TransparentContainer',
        207: 'SourceNGRANNode-ToTargetNGRANNode-TransparentContainer',
        208: 'TargetNGRANNode-ToSourceNGRANNode-TransparentContainer',
        209: 'TargetNGRANNode-ToSourceNGRANNode-TransparentContainer',
        210: 'UEHistoryInformation',
        211: 'UEHistoryInformation',
        212: 'UEHistoryInformation',
        213: 'UEContextSuspendRequest',
        214: 'UEContextResumeRequest',
        215: 'UplinkRANConfigurationTransfer',
        216: 'DownlinkRANConfigurationTransfer',
        217: 'RANConfigurationUpdate',
        218: 'RANConfigurationUpdate',
        219: 'RANConfigurationUpdate',
        220: 'RANConfigurationUpdate',
        221: 'RANConfigurationUpdate',
        222: 'RANConfigurationUpdate',
        223: 'RANConfigurationUpdate',
        224: 'RANConfigurationUpdate',
        225: 'RANConfigurationUpdate',
        226: 'RANConfigurationUpdate',
        227: 'RANConfigurationUpdate',
        228: 'RANConfigurationUpdate',
        229: 'RANConfigurationUpdate',
        230: 'RANConfigurationUpdate',
        231: 'RANConfigurationUpdate',
        232: 'RANConfigurationUpdate',
        233: 'RANConfigurationUpdate',
        234: 'RANConfigurationUpdate',
        235: 'RANConfigurationUpdate',
        236: 'RANConfigurationUpdate',
        237: 'RANConfigurationUpdate',
        238: 'RANConfigurationUpdate',
        239: 'RANConfigurationUpdate',
        240: 'RANConfigurationUpdate',
        241: 'RANConfigurationUpdate',
        242: 'RANConfigurationUpdate',
        243: 'RANConfigurationUpdate',
        244: 'RANConfigurationUpdate',
        245: 'RANConfigurationUpdate',
        246: 'RANConfigurationUpdate',
        247: 'RANConfigurationUpdate',
        248: 'RANConfigurationUpdate',
        249: 'RANConfigurationUpdate',
        250: 'RANConfigurationUpdate',
        251: 'RANConfigurationUpdate',
        252: 'RANConfigurationUpdate',
        253: 'RANConfigurationUpdate',
        254: 'RANConfigurationUpdate',
        255: 'RANConfigurationUpdate',
        256: 'RANConfigurationUpdate',
        257: 'RANConfigurationUpdate',
        258: 'RANConfigurationUpdate',
        259: 'RANConfigurationUpdate',
        260: 'RANConfigurationUpdate',
        261: 'RANConfigurationUpdate',
        262: 'RANConfigurationUpdate',
        263: 'RANConfigurationUpdate',
        264: 'RANConfigurationUpdate',
        265: 'RANConfigurationUpdate',
        266: 'RANConfigurationUpdate',
        267: 'RANConfigurationUpdate',
        268: 'RANConfigurationUpdate',
        269: 'RANConfigurationUpdate',
        270: 'RANConfigurationUpdate',
        271: 'RANConfigurationUpdate',
        272: 'RANConfigurationUpdate',
        273: 'RANConfigurationUpdate',
        274: 'RANConfigurationUpdate',
        275: 'RANConfigurationUpdate',
        276: 'RANConfigurationUpdate',
        277: 'RANConfigurationUpdate',
        278: 'RANConfigurationUpdate',
        279: 'RANConfigurationUpdate',
        280: 'RANConfigurationUpdate',
        281: 'RANConfigurationUpdate',
        282: 'RANConfigurationUpdate',
        283: 'RANConfigurationUpdate',
        284: 'RANConfigurationUpdate',
        285: 'RANConfigurationUpdate',
        286: 'RANConfigurationUpdate',
        287: 'RANConfigurationUpdate',
        288: 'RANConfigurationUpdate',
        289: 'RANConfigurationUpdate',
        290: 'RANConfigurationUpdate',
        291: 'RANConfigurationUpdate',
        292: 'PDUSessionResourceSetupResponse',
        293: 'RANConfigurationUpdate',
        294: 'RANConfigurationUpdate',
        295: 'RANConfigurationUpdate',
        296: 'RANConfigurationUpdate',
        297: 'RANConfigurationUpdate',
        298: 'RANConfigurationUpdate',
        299: 'RANConfigurationUpdate',
        300: 'RANConfigurationUpdate',
        301: 'RANConfigurationUpdate',
        302: 'RANConfigurationUpdate',
        303: 'RANConfigurationUpdate',
        304: 'RANConfigurationUpdate',
        305: 'RANConfigurationUpdate',
        306: 'RANConfigurationUpdate',
        307: 'RANConfigurationUpdate',
        308: 'RANConfigurationUpdate',
        309: 'RANConfigurationUpdate',
        310: 'RANConfigurationUpdate',
        311: 'RANConfigurationUpdate',
        312: 'RANConfigurationUpdate',
        313: 'RANConfigurationUpdate',
        314: 'RANConfigurationUpdate',
        315: 'RANConfigurationUpdate',
        316: 'RANConfigurationUpdate',
        317: 'RANConfigurationUpdate',
        318: 'RANConfigurationUpdate',
        319: 'RANConfigurationUpdate',
        320: 'RANConfigurationUpdate',
        321: 'RANConfigurationUpdate',
        322: 'RANConfigurationUpdate',
        323: 'RANConfigurationUpdate',
        324: 'RANConfigurationUpdate',
        325: 'RANConfigurationUpdate',
        326: 'RANConfigurationUpdate',
        327: 'RANConfigurationUpdate',
        328: 'RANConfigurationUpdate',
        329: 'RANConfigurationUpdate',
        330: 'RANConfigurationUpdate',
        331: 'RANConfigurationUpdate',
        332: 'RANConfigurationUpdate',
        333: 'RANConfigurationUpdate',
        334: 'RANConfigurationUpdate',
        335: 'RANConfigurationUpdate',
        336: 'RANConfigurationUpdate',
        337: 'RANConfigurationUpdate',
        338: 'RANConfigurationUpdate',
        339: 'RANConfigurationUpdate',
        340: 'RANConfigurationUpdate',
        341: 'RANConfigurationUpdate',
        342: 'RANConfigurationUpdate',
        343: 'RANConfigurationUpdate',
        344: 'RANConfigurationUpdate',
        345: 'RANConfigurationUpdate',
        346: 'RANConfigurationUpdate',
        347: 'RANConfigurationUpdate',
        348: 'RANConfigurationUpdate',
        349: 'RANConfigurationUpdate',
        350: 'RANConfigurationUpdate',
        351: 'RANConfigurationUpdate',
        352: 'RANConfigurationUpdate',
        353: 'RANConfigurationUpdate',
        354: 'RANConfigurationUpdate',
        355: 'RANConfigurationUpdate',
        356: 'RANConfigurationUpdate',
        357: 'RANConfigurationUpdate',
        358: 'RANConfigurationUpdate',
        359: 'RANConfigurationUpdate',
        360: 'RANConfigurationUpdate',
        361: 'RANConfigurationUpdate',
        362: 'RANConfigurationUpdate',
        363: 'RANConfigurationUpdate',
        364: 'RANConfigurationUpdate',
        365: 'RANConfigurationUpdate',
        366: 'RANConfigurationUpdate',
        367: 'RANConfigurationUpdate',
        368: 'RANConfigurationUpdate',
        369: 'RANConfigurationUpdate',
        370: 'RANConfigurationUpdate',
        371: 'RANConfigurationUpdate',
        372: 'RANConfigurationUpdate',
        373: 'RANConfigurationUpdate',
        374: 'RANConfigurationUpdate',
        375: 'RANConfigurationUpdate',
        376: 'RANConfigurationUpdate',
        377: 'RANConfigurationUpdate',
        378: 'RANConfigurationUpdate',
        379: 'RANConfigurationUpdate',
        380: 'RANConfigurationUpdate',
        381: 'RANConfigurationUpdate',
        382: 'RANConfigurationUpdate',
        383: 'RANConfigurationUpdate',
        384: 'RANConfigurationUpdate',
        385: 'RANConfigurationUpdate',
        386: 'RANConfigurationUpdate',
        387: 'RANConfigurationUpdate',
        388: 'RANConfigurationUpdate',
        389: 'RANConfigurationUpdate',
        390: 'RANConfigurationUpdate',
        391: 'RANConfigurationUpdate',
        392: 'RANConfigurationUpdate',
        393: 'RANConfigurationUpdate',
        394: 'RANConfigurationUpdate',
        395: 'RANConfigurationUpdate',
        396: 'RANConfigurationUpdate',
        397: 'RANConfigurationUpdate',
        398: 'RANConfigurationUpdate',
        399: 'RANConfigurationUpdate',
        400: 'RANConfigurationUpdate',
        401: 'RANConfigurationUpdate',
        402: 'RANConfigurationUpdate',
        403: 'RANConfigurationUpdate',
        404: 'RANConfigurationUpdate',
        405: 'RANConfigurationUpdate',
        406: 'RANConfigurationUpdate',
        407: 'RANConfigurationUpdate',
        408: 'RANConfigurationUpdate',
        409: 'RANConfigurationUpdate',
        410: 'RANConfigurationUpdate',
        411: 'RANConfigurationUpdate',
        412: 'RANConfigurationUpdate',
        413: 'RANConfigurationUpdate',
        414: 'RANConfigurationUpdate',
        415: 'RANConfigurationUpdate',
        416: 'RANConfigurationUpdate',
        417: 'RANConfigurationUpdate',
        418: 'RANConfigurationUpdate',
        419: 'RANConfigurationUpdate',
        420: 'RANConfigurationUpdate',
        421: 'RANConfigurationUpdate',
        422: 'RANConfigurationUpdate',
        423: 'RANConfigurationUpdate',
        424: 'RANConfigurationUpdate',
        425: 'RANConfigurationUpdate',
        426: 'RANConfigurationUpdate',
        427: 'RANConfigurationUpdate',
        428: 'RANConfigurationUpdate',
        429: 'RANConfigurationUpdate',
        430: 'RANConfigurationUpdate',
        431: 'RANConfigurationUpdate',
        432: 'RANConfigurationUpdate',
        433: 'RANConfigurationUpdate',
        434: 'RANConfigurationUpdate',
        435: 'RANConfigurationUpdate',
        436: 'RANConfigurationUpdate',
        437: 'RANConfigurationUpdate',
        438: 'RANConfigurationUpdate',
        439: 'RANConfigurationUpdate',
        440: 'RANConfigurationUpdate',
        441: 'RANConfigurationUpdate',
        442: 'RANConfigurationUpdate',
        443: 'RANConfigurationUpdate',
        444: 'RANConfigurationUpdate',
        445: 'RANConfigurationUpdate',
        446: 'RANConfigurationUpdate',
        447: 'RANConfigurationUpdate',
        448: 'RANConfigurationUpdate',
        449: 'RANConfigurationUpdate',
        450: 'RANConfigurationUpdate',
        451: 'RANConfigurationUpdate',
        452: 'RANConfigurationUpdate',
        453: 'RANConfigurationUpdate',
        454: 'RANConfigurationUpdate',
        455: 'RANConfigurationUpdate',
        456: 'RANConfigurationUpdate',
        457: 'RANConfigurationUpdate',
        458: 'RANConfigurationUpdate',
        459: 'RANConfigurationUpdate',
        460: 'RANConfigurationUpdate',
        461: 'RANConfigurationUpdate',
        462: 'RANConfigurationUpdate',
        463: 'RANConfigurationUpdate',
        464: 'RANConfigurationUpdate',
        465: 'RANConfigurationUpdate',
        466: 'RANConfigurationUpdate',
        467: 'RANConfigurationUpdate',
        468: 'RANConfigurationUpdate',
        469: 'RANConfigurationUpdate',
        470: 'RANConfigurationUpdate',
        471: 'RANConfigurationUpdate',
        472: 'RANConfigurationUpdate',
        473: 'RANConfigurationUpdate',
        474: 'RANConfigurationUpdate',
        475: 'RANConfigurationUpdate',
        476: 'RANConfigurationUpdate',
        477: 'RANConfigurationUpdate',
        478: 'RANConfigurationUpdate',
        479: 'RANConfigurationUpdate',
        480: 'RANConfigurationUpdate',
        481: 'RANConfigurationUpdate',
        482: 'RANConfigurationUpdate',
        483: 'RANConfigurationUpdate',
        484: 'RANConfigurationUpdate',
        485: 'RANConfigurationUpdate',
        486: 'RANConfigurationUpdate',
        487: 'RANConfigurationUpdate',
        488: 'RANConfigurationUpdate',
        489: 'RANConfigurationUpdate',
        490: 'RANConfigurationUpdate',
        491: 'RANConfigurationUpdate',
        492: 'RANConfigurationUpdate',
        493: 'RANConfigurationUpdate',
        494: 'RANConfigurationUpdate',
        495: 'RANConfigurationUpdate',
        496: 'RANConfigurationUpdate',
        497: 'RANConfigurationUpdate',
        498: 'RANConfigurationUpdate',
        499: 'RANConfigurationUpdate',
        500: 'RANConfigurationUpdate',
    }

    @staticmethod
    def decode_per_length_determinant(data, offset):
        """解码PER长度 determinant"""
        if offset >= len(data):
            return 0, offset

        # 如果第一个字节的最高位是1，则长度是多字节格式
        if data[offset] & 0x80:
            # 计算后续字节数
            num_bytes = (data[offset] & 0x7F) + 1
            if offset + num_bytes > len(data):
                return 0, offset + 1

            # 读取长度值
            length = 0
            for i in range(num_bytes):
                length = (length << 8) | data[offset + 1 + i]
            return length, offset + 1 + num_bytes
        else:
            # 单字节长度
            return data[offset], offset + 1

    @staticmethod
    def get_procedure_name(code):
        """获取过程名称"""
        return NGAPParser.PROCEDURE_CODES.get(code, f'Unknown-{code}')

    @staticmethod
    def get_pdu_type_name(pdu_type):
        """获取PDU类型名称"""
        return NGAPParser.PDU_TYPES.get(pdu_type, f'Unknown-{pdu_type}')

    @staticmethod
    def get_ie_name(ie_id):
        """获取IE名称"""
        return NGAPParser.IE_IDS.get(ie_id, f'id-{ie_id}')

    @staticmethod
    def get_criticality_name(criticality):
        """获取关键性名称"""
        return NGAPParser.CRITICALITY.get(criticality, f'Unknown-{criticality}')


def add_ngap_layer(data, tree):
    """添加NGAP应用层

    NGAP作为独立的应用层协议显示
    """
    try:
        if len(data) < 4:
            error_item = QTreeWidgetItem(["NG Application Protocol - Data too short"])
            tree.addTopLevelItem(error_item)
            return

        offset = 0

        # 解析NGAP-PDU类型 (前3个bit)
        pdu_type = (data[0] & 0xE0) >> 5
        pdu_type_name = NGAPParser.get_pdu_type_name(pdu_type)

        # 尝试解析消息类型名称
        message_name = ""
        if pdu_type == 0:  # initiatingMessage
            message_name = "initiatingMessage"
        elif pdu_type == 1:  # successfulOutcome
            message_name = "successfulOutcome"
        elif pdu_type == 2:  # unsuccessfulOutcome
            message_name = "unsuccessfulOutcome"

        ngap_item = QTreeWidgetItem([f"NG Application Protocol ({message_name})"])
        ngap_item.setForeground(0, QBrush(QColor("#0891b2")))
        font = ngap_item.font(0)
        font.setBold(True)
        ngap_item.setFont(0, font)
        tree.addTopLevelItem(ngap_item)

        # NGAP-PDU节点
        pdu_item = _add_tree_item(ngap_item, "NGAP-PDU", f"{message_name} ({pdu_type})")

        # 解析PDU内容
        if pdu_type in [0, 1, 2]:  # initiatingMessage, successfulOutcome, unsuccessfulOutcome
            _parse_ngap_pdu_content(data, offset, pdu_item, pdu_type, ngap_item)
        else:
            # 其他PDU类型，显示原始数据
            _add_tree_item(ngap_item, "Raw Data", data[:100].hex() + "..." if len(data) > 100 else data.hex())

    except Exception as e:
        error_item = QTreeWidgetItem(["NG Application Protocol - Parse Error"])
        _add_tree_item(error_item, "Error", str(e)[:100])
        tree.addTopLevelItem(error_item)


def _add_tree_item(parent, key, value, color=None):
    """添加树节点，支持颜色"""
    item = QTreeWidgetItem([f"{key}: {value}"])

    if color is None:
        key_lower = key.lower()
        if any(kw in key_lower for kw in ['frame', 'ethernet', 'internet protocol', 'transmission', 'user datagram', 'stream control']):
            item.setForeground(0, QBrush(QColor("#1e40af")))
        elif any(kw in key_lower for kw in ['source', 'destination', 'address']):
            item.setForeground(0, QBrush(QColor("#7c3aed")))
        elif any(kw in key_lower for kw in ['length', 'size', 'count']):
            item.setForeground(0, QBrush(QColor("#059669")))
        elif 'flag' in key_lower:
            item.setForeground(0, QBrush(QColor("#ea580c")))
        else:
            item.setForeground(0, QBrush(QColor("#6b7280")))
    else:
        item.setForeground(0, QBrush(color))

    parent.addChild(item)
    return item


def _parse_ngap_pdu_content(data, offset, parent, pdu_type, root_item):
    """解析NGAP PDU内容

    NGAP-PDU结构:
    - initiatingMessage/successfulOutcome/unsuccessfulOutcome
        - procedureCode (ProcedureCode)
        - criticality (Criticality)
        - value (具体消息内容)
    """
    try:
        pos = offset

        # 读取procedureCode和criticality
        # procedureCode通常是2字节整数，criticality是1字节枚举
        if pos + 3 > len(data):
            _add_tree_item(parent, "Parse Error", "Data too short for PDU content")
            return

        # 解析procedureCode (通常在字节1-2)
        procedure_code = data[1] if len(data) > 1 else 0
        procedure_code = (procedure_code << 8) | (data[2] if len(data) > 2 else 0)
        procedure_name = NGAPParser.get_procedure_name(procedure_code)

        # 解析criticality (通常在字节3)
        criticality = data[3] if len(data) > 3 else 0
        criticality_name = NGAPParser.get_criticality_name(criticality)

        # 添加PDU类型节点
        pdu_content_item = _add_tree_item(parent, pdu_type == 0 and "initiatingMessage" or
                                             pdu_type == 1 and "successfulOutcome" or "unsuccessfulOutcome", "")

        _add_tree_item(pdu_content_item, "procedureCode", f"{procedure_name} ({procedure_code})")
        _add_tree_item(pdu_content_item, "criticality", f"{criticality_name} ({criticality})")

        # 解析value部分
        # value通常从第4字节开始
        if len(data) > 4:
            value_item = _add_tree_item(pdu_content_item, "value", "")

            # 解析protocolIEs列表
            _parse_ngap_protocol_ies(data, 4, value_item, procedure_name, root_item)

    except Exception as e:
        _add_tree_item(parent, "Parse Error", str(e)[:100])


def _parse_ngap_protocol_ies(data, offset, parent, procedure_name, root_item):
    """解析NGAP ProtocolIEs列表

    ProtocolIEs列表包含多个IE (Information Element)
    每个IE包含:
    - id (IE-ID)
    - criticality (Criticality)
    - value (具体值)
    """
    try:
        pos = offset
        ie_count = 0
        max_ies = 50  # 限制最多解析50个IE

        # 显示消息类型作为根节点
        message_item = _add_tree_item(root_item, procedure_name, "")
        parent.addChild(message_item)

        # 尝试解析IEs数量 (如果有的话)
        # ASN.1 PER编码中，列表长度可能以特定方式编码
        # 这里尝试简单的检测

        while pos < len(data) and ie_count < max_ies:
            # 检查是否还有足够的数据读取IE头
            if pos + 4 > len(data):
                break

            # 读取IE-ID (通常是2字节)
            ie_id = (data[pos] << 8) | data[pos + 1]
            ie_name = NGAPParser.get_ie_name(ie_id)
            pos += 2

            # 读取criticality (1字节)
            criticality = data[pos]
            criticality_name = NGAPParser.get_criticality_name(criticality)
            pos += 1

            # 读取长度 (ASN.1 PER编码)
            length, pos = NGAPParser.decode_per_length_determinant(data, pos)

            # 创建IE节点
            ie_item = _add_tree_item(message_item, f"protocolIEs: Item {ie_count}", "")
            ie_count += 1

            # IE详细信息
            protocol_ie_field_item = _add_tree_item(ie_item, "ProtocolIE-Field", "")
            _add_tree_item(protocol_ie_field_item, "id", f"{ie_name} ({ie_id})")
            _add_tree_item(protocol_ie_field_item, "criticality", f"{criticality_name} ({criticality})")

            # 解析IE value
            if pos + length <= len(data):
                value_item = _add_tree_item(protocol_ie_field_item, "value", "")

                # 根据IE类型解析具体值
                if ie_id == 1:  # AMF-UE-NGAP-ID
                    amf_ue_id = 0
                    for i in range(min(4, length)):
                        amf_ue_id = (amf_ue_id << 8) | data[pos + i]
                    _add_tree_item(value_item, "AMF-UE-NGAP-ID", str(amf_ue_id))
                elif ie_id == 2:  # RAN-UE-NGAP-ID
                    ran_ue_id = 0
                    for i in range(min(4, length)):
                        ran_ue_id = (ran_ue_id << 8) | data[pos + i]
                    _add_tree_item(value_item, "RAN-UE-NGAP-ID", str(ran_ue_id))
                elif ie_id == 24:  # NAS-PDU
                    nas_hex = data[pos:pos+length].hex()[:100]
                    _add_tree_item(value_item, "NAS-PDU", nas_hex + "..." if len(data[pos:pos+length]) > 50 else nas_hex)
                else:
                    # 其他IE类型，显示原始数据
                    value_hex = data[pos:pos+min(length, 50)].hex()
                    _add_tree_item(value_item, ie_name, value_hex + "..." if length > 50 else value_hex)

                pos += length
            else:
                _add_tree_item(protocol_ie_field_item, "value", f"[Error: length {length} exceeds data size]")

        # 显示IEs总数
        if ie_count > 0:
            first_ie = message_item.child(0)
            if first_ie:
                message_item.setText(0, f"{procedure_name} ({ie_count} items)")

    except Exception as e:
        _add_tree_item(parent, "Parse Error", str(e)[:100])
        _add_tree_item(parent, "Raw Data", data[offset:offset+50].hex() + "..." if len(data) - offset > 50 else data[offset:].hex())
