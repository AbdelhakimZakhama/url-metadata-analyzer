class FileData
  include Mongoid::Document
  include Mongoid::Timestamps

  field :scan_id, type: BSON::ObjectId
  field :detected_samples, type: Array, default: []
  field :undetected_samples, type: Array, default: []

  belongs_to :virus_total, foreign_key: :scan_id, class_name: 'VirusTotal'
end