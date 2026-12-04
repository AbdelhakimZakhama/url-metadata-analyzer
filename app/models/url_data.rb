class UrlData
  include Mongoid::Document
  include Mongoid::Timestamps

  field :scan_id, type: BSON::ObjectId
  field :detected_urls, type: Array, default: []
  field :undetected_urls, type: Array, default: []

  belongs_to :virus_total, foreign_key: :scan_id, class_name: 'VirusTotal'
end